-- beichen-perms: operator-installed write procedures (MariaDB / MySQL).
--
-- Install ONCE, in the same database that holds the luckperms_* tables, with a
-- DBA account (not the restricted write user), e.g.:
--   mariadb luckperms < sql/write-procedures.sql
-- The guest never creates or alters these; it only CALLs them by the operator
-- named statements in ../db-write-statements.example.toml ([db.luckperms-write.statements]).
--
-- Why procedures: the luckperms permission tables have no unique key on the
-- natural key (holder, permission, server, world, contexts), so a plain INSERT
-- cannot replace an existing grant/deny and INSERT ... ON DUPLICATE KEY UPDATE
-- would just append another row. Each procedure below is the atomic unit the
-- host can send as ONE prepared statement (CALL ... (?, ...)):
--   serialize per holder with GET_LOCK, then in one transaction
--   DELETE the old row(s) for the exact natural key + INSERT the new row,
--   bump the revision counter, COMMIT. Any error rolls back (EXIT HANDLER).
--
-- SECURITY INVOKER: privileges are checked against the calling (write) user.
-- Grant that user exactly:
--   GRANT EXECUTE ON <db>.beichen_perms_* TO '<write-user>'@'<host>';
--   GRANT SELECT, INSERT, UPDATE, DELETE ON <db>.luckperms_* TO ...;
--   GRANT SELECT, INSERT, UPDATE ON <db>.beichen_permission_revision TO ...;
-- (adjust names/host to the deployment; the write user needs no CREATE/DROP.)
--
-- Revision counter (mutation indicator, same transaction as the change):
--   beichen_permission_revision(id=1, revision) is incremented by 1 inside the
--   writing transaction, before COMMIT, only when the call actually changed
--   rows. A visible increment therefore means the change is committed; a
--   reader that sees revision R, reloads its snapshots, re-reads the revision
--   and only advances its watermark when it still reads R never loses a write
--   that committed mid-reload. External writers that do not use these
--   procedures do not bump the counter; keep any periodic reload as fallback.
--
-- Driver note: the procedures emit NO result sets (no SELECT output; GET_LOCK
-- is tested via SET, existence via IF EXISTS), which fits the host's
-- mysql_async exec_iter + for_each + drop + pool-cleanup draining exactly.
-- Prepared CALL with ? placeholders for IN parameters is supported by both
-- MariaDB (docs: CALL "can also be executed as a prepared statement.
-- Placeholders can be used for IN, OUT and INOUT parameters") and MySQL
-- (docs: in prepared CALL statements "placeholders can be used for IN
-- parameters"); mysql_async negotiates CLIENT_MULTI_RESULTS |
-- CLIENT_PS_MULTI_RESULTS by default.
--
-- Context matching: server/world columns and the contexts JSON text are
-- matched exactly, as the guest always writes them canonicalized (sorted
-- JSON). Legacy rows stored under the undashed UUID spelling, or with a
-- differently-cased permission/group name, ARE matched and consolidated to
-- the dashed/lowercase spelling by the user/group procedures.

CREATE TABLE IF NOT EXISTS beichen_permission_revision (
    id TINYINT NOT NULL PRIMARY KEY,
    revision BIGINT UNSIGNED NOT NULL DEFAULT 0
) ENGINE = InnoDB;
INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);

-- ---------------------------------------------------------------------------
-- user permission set: replace grant/deny for (uuid, permission, server, world, contexts)
-- Any group.<target> node (grant or deny) also takes the target group's lock
-- (user lock, then group lock -- the set_user_parent order) and requires the
-- target group to exist inside the transaction, so a concurrent
-- beichen_perms_delete_group cannot remove the group between the check and
-- the INSERT and leave a dangling group.<target> row behind. Replacing a true
-- group.<name> membership with a deny repairs a stale stored primary_group
-- in the same transaction (see unset below).
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_set_user_permission;
DELIMITER //
CREATE PROCEDURE beichen_perms_set_user_permission(
    IN p_uuid VARCHAR(64),
    IN p_permission VARCHAR(512),
    IN p_value TINYINT,
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_expiry BIGINT,
    IN p_contexts TEXT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_plain VARCHAR(32) DEFAULT '';
    DECLARE v_dashed VARCHAR(36) DEFAULT '';
    DECLARE v_want_u VARCHAR(64) DEFAULT '';
    DECLARE v_want_g VARCHAR(64) DEFAULT '';
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_lock_g VARCHAR(64) DEFAULT '';
    DECLARE v_group VARCHAR(512) DEFAULT '';
    DECLARE v_removed VARCHAR(512) DEFAULT '';
    DECLARE v_new_primary VARCHAR(512) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock_g <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_g); END IF;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_plain = REPLACE(LOWER(p_uuid), '-', '');
    IF CHAR_LENGTH(v_plain) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: uuid invalido';
    END IF;
    SET v_dashed = CONCAT(SUBSTRING(v_plain, 1, 8), '-', SUBSTRING(v_plain, 9, 4), '-',
                          SUBSTRING(v_plain, 13, 4), '-', SUBSTRING(v_plain, 17, 4), '-',
                          SUBSTRING(v_plain, 21, 12));
    SET v_want_u = CONCAT('becp_u_', LEFT(MD5(v_plain), 32));
    IF COALESCE(GET_LOCK(v_want_u, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;
    SET v_lock = v_want_u;
    IF LEFT(LOWER(p_permission), 6) = 'group.' THEN
        SET v_group = LOWER(TRIM(SUBSTRING(p_permission, 7)));
    END IF;
    IF v_group <> '' THEN
        SET v_want_g = CONCAT('becp_g_', LEFT(MD5(v_group), 32));
        IF COALESCE(GET_LOCK(v_want_g, 5), 0) <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
        END IF;
        SET v_lock_g = v_want_g;
    END IF;

    START TRANSACTION;
    IF v_group <> '' AND v_group <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = v_group) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo destino no existe';
    END IF;
    DELETE FROM luckperms_user_permissions
     WHERE uuid IN (v_plain, v_dashed)
       AND LOWER(permission) = LOWER(p_permission)
       AND server = p_server AND world = p_world AND contexts = p_contexts;
    INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
    VALUES (v_dashed, p_permission, p_value, p_server, p_world, p_expiry, p_contexts);
    IF p_value = 0 AND v_group <> '' THEN
        SET v_removed = v_group;
        SET v_new_primary = COALESCE((
            SELECT LOWER(TRIM(SUBSTRING(permission, 7)))
              FROM luckperms_user_permissions
             WHERE uuid IN (v_plain, v_dashed)
               AND value <> 0
               AND LEFT(LOWER(permission), 6) = 'group.'
               AND TRIM(SUBSTRING(permission, 7)) <> ''
               AND (server = '' OR LOWER(server) = 'global')
               AND (world = '' OR LOWER(world) = 'global')
               AND TRIM(contexts) IN ('', '{}', 'null')
             ORDER BY (expiry <> 0) DESC, expiry ASC, LOWER(permission) ASC
             LIMIT 1), 'default');
        UPDATE luckperms_players
           SET primary_group = v_new_primary
         WHERE uuid IN (v_plain, v_dashed)
           AND LOWER(TRIM(primary_group)) = v_removed
           AND NOT EXISTS (
               SELECT 1 FROM luckperms_user_permissions up2
                WHERE up2.uuid IN (v_plain, v_dashed)
                  AND up2.value <> 0
                  AND LEFT(LOWER(up2.permission), 6) = 'group.'
                  AND LOWER(TRIM(SUBSTRING(up2.permission, 7))) = v_removed
                  AND (up2.server = '' OR LOWER(up2.server) = 'global')
                  AND (up2.world = '' OR LOWER(up2.world) = 'global')
                  AND TRIM(up2.contexts) IN ('', '{}', 'null'));
    END IF;
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    IF v_lock_g <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_g); END IF;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- user permission unset: delete (uuid, permission, server, world, contexts); idempotent
-- Parent remove (group.<name>) also repairs the stored primary_group in the
-- same transaction: if the deleted node was the global membership behind
-- primary_group, the stored value is stale the moment the row is gone, so
-- it becomes the first remaining global true parent (resolver order:
-- temporary first, sooner expiry first, then name -- the order settle_primary
-- repairs to in memory) or 'default' when none remains. A scoped removal
-- that leaves a global membership for the same group does not move it.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_unset_user_permission;
DELIMITER //
CREATE PROCEDURE beichen_perms_unset_user_permission(
    IN p_uuid VARCHAR(64),
    IN p_permission VARCHAR(512),
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_contexts TEXT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_plain VARCHAR(32) DEFAULT '';
    DECLARE v_dashed VARCHAR(36) DEFAULT '';
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_removed VARCHAR(512) DEFAULT '';
    DECLARE v_new_primary VARCHAR(512) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE v_n INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_plain = REPLACE(LOWER(p_uuid), '-', '');
    IF CHAR_LENGTH(v_plain) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: uuid invalido';
    END IF;
    SET v_dashed = CONCAT(SUBSTRING(v_plain, 1, 8), '-', SUBSTRING(v_plain, 9, 4), '-',
                          SUBSTRING(v_plain, 13, 4), '-', SUBSTRING(v_plain, 17, 4), '-',
                          SUBSTRING(v_plain, 21, 12));
    SET v_lock = CONCAT('becp_u_', LEFT(MD5(v_plain), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    DELETE FROM luckperms_user_permissions
     WHERE uuid IN (v_plain, v_dashed)
       AND LOWER(permission) = LOWER(p_permission)
       AND server = p_server AND world = p_world AND contexts = p_contexts;
    SET v_n = ROW_COUNT();
    IF v_n > 0 THEN
        IF LEFT(LOWER(p_permission), 6) = 'group.'
           AND TRIM(SUBSTRING(p_permission, 7)) <> '' THEN
            SET v_removed = LOWER(TRIM(SUBSTRING(p_permission, 7)));
            SET v_new_primary = COALESCE((
                SELECT LOWER(TRIM(SUBSTRING(permission, 7)))
                  FROM luckperms_user_permissions
                 WHERE uuid IN (v_plain, v_dashed)
                   AND value <> 0
                   AND LEFT(LOWER(permission), 6) = 'group.'
                   AND TRIM(SUBSTRING(permission, 7)) <> ''
                   AND (server = '' OR LOWER(server) = 'global')
                   AND (world = '' OR LOWER(world) = 'global')
                   AND TRIM(contexts) IN ('', '{}', 'null')
                 ORDER BY (expiry <> 0) DESC, expiry ASC, LOWER(permission) ASC
                 LIMIT 1), 'default');
            UPDATE luckperms_players
               SET primary_group = v_new_primary
             WHERE uuid IN (v_plain, v_dashed)
               AND LOWER(TRIM(primary_group)) = v_removed
               AND NOT EXISTS (
                   SELECT 1 FROM luckperms_user_permissions up2
                    WHERE up2.uuid IN (v_plain, v_dashed)
                      AND up2.value <> 0
                      AND LEFT(LOWER(up2.permission), 6) = 'group.'
                      AND LOWER(TRIM(SUBSTRING(up2.permission, 7))) = v_removed
                      AND (up2.server = '' OR LOWER(up2.server) = 'global')
                      AND (up2.world = '' OR LOWER(up2.world) = 'global')
                      AND TRIM(up2.contexts) IN ('', '{}', 'null'));
        END IF;
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group permission set: replace grant/deny for (group, permission, server, world, contexts)
-- Any group.<target> node (grant or deny) also takes the target group's lock
-- in canonical order (LEAST before GREATEST, skipping duplicate when equal)
-- and requires the target to exist inside the transaction, so concurrent
-- A->group.B / B->group.A calls cannot deadlock and beichen_perms_delete_group
-- cannot delete the target between the check and the INSERT (dangling node).
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_set_group_permission;
DELIMITER //
CREATE PROCEDURE beichen_perms_set_group_permission(
    IN p_group VARCHAR(128),
    IN p_permission VARCHAR(512),
    IN p_value TINYINT,
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_expiry BIGINT,
    IN p_contexts TEXT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock_a VARCHAR(64) DEFAULT '';
    DECLARE v_lock_b VARCHAR(64) DEFAULT '';
    DECLARE v_want_1 VARCHAR(64) DEFAULT '';
    DECLARE v_want_2 VARCHAR(64) DEFAULT '';
    DECLARE v_lock_1 VARCHAR(64) DEFAULT '';
    DECLARE v_lock_2 VARCHAR(64) DEFAULT '';
    DECLARE v_target VARCHAR(512) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock_2 <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_2); END IF;
        IF v_lock_1 <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_1); END IF;
        RESIGNAL;
    END;

    SET v_lock_a = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF LEFT(LOWER(p_permission), 6) = 'group.' THEN
        SET v_target = LOWER(TRIM(SUBSTRING(p_permission, 7)));
    END IF;
    IF v_target <> '' THEN
        SET v_lock_b = CONCAT('becp_g_', LEFT(MD5(v_target), 32));
    END IF;
    IF v_lock_b <> '' AND v_lock_b <> v_lock_a THEN
        SET v_want_1 = LEAST(v_lock_a, v_lock_b);
        SET v_want_2 = GREATEST(v_lock_a, v_lock_b);
    ELSE
        SET v_want_1 = v_lock_a;
    END IF;

    IF COALESCE(GET_LOCK(v_want_1, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;
    SET v_lock_1 = v_want_1;
    IF v_want_2 <> '' THEN
        IF COALESCE(GET_LOCK(v_want_2, 5), 0) <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
        END IF;
        SET v_lock_2 = v_want_2;
    END IF;

    START TRANSACTION;
    IF LOWER(p_group) <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo destino no existe';
    END IF;
    IF v_target <> '' AND v_target <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = v_target) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo destino no existe';
    END IF;
    DELETE FROM luckperms_group_permissions
     WHERE LOWER(name) = LOWER(p_group)
       AND LOWER(permission) = LOWER(p_permission)
       AND server = p_server AND world = p_world AND contexts = p_contexts;
    INSERT INTO luckperms_group_permissions (name, permission, value, server, world, expiry, contexts)
    VALUES (LOWER(p_group), p_permission, p_value, p_server, p_world, p_expiry, p_contexts);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    IF v_lock_2 <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_2); END IF;
    SET v_rel = RELEASE_LOCK(v_lock_1);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group permission unset: delete (group, permission, server, world, contexts); idempotent
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_unset_group_permission;
DELIMITER //
CREATE PROCEDURE beichen_perms_unset_group_permission(
    IN p_group VARCHAR(128),
    IN p_permission VARCHAR(512),
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_contexts TEXT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE v_n INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_lock = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    DELETE FROM luckperms_group_permissions
     WHERE LOWER(name) = LOWER(p_group)
       AND LOWER(permission) = LOWER(p_permission)
       AND server = p_server AND world = p_world AND contexts = p_contexts;
    SET v_n = ROW_COUNT();
    IF v_n > 0 THEN
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group create: insert-if-absent (idempotent); bumps revision only on insert
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_create_group;
DELIMITER //
CREATE PROCEDURE beichen_perms_create_group(IN p_group VARCHAR(128))
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_lock = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group)) THEN
        INSERT INTO luckperms_groups (name) VALUES (LOWER(p_group));
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group delete: refuses while in use; otherwise atomically removes the group
-- row AND its own permission rows. In use = any luckperms_players.primary_group,
-- any user group.<name> node, or any OTHER group's group.<name> node (any
-- value/expiry). 'default' is never deletable. Deleting an absent group is a
-- successful no-op (no revision bump). Remove references first (parent remove
-- on the holders, parent set elsewhere) to free a group.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_delete_group;
DELIMITER //
CREATE PROCEDURE beichen_perms_delete_group(IN p_group VARCHAR(128))
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE v_n INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_lock = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF LOWER(p_group) = 'default' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo default no se puede borrar';
    END IF;
    IF EXISTS (SELECT 1 FROM luckperms_players WHERE LOWER(primary_group) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: grupo en uso (grupo primario de un jugador)';
    END IF;
    IF EXISTS (SELECT 1 FROM luckperms_user_permissions
                WHERE LEFT(LOWER(permission), 6) = 'group.'
                  AND LOWER(TRIM(SUBSTRING(permission, 7))) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: grupo en uso (un usuario lo hereda)';
    END IF;
    IF EXISTS (SELECT 1 FROM luckperms_group_permissions
                WHERE LOWER(name) <> LOWER(p_group)
                  AND LEFT(LOWER(permission), 6) = 'group.'
                  AND LOWER(TRIM(SUBSTRING(permission, 7))) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: grupo en uso (otro grupo lo hereda)';
    END IF;
    DELETE FROM luckperms_group_permissions WHERE LOWER(name) = LOWER(p_group);
    DELETE FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group);
    SET v_n = ROW_COUNT();
    IF v_n > 0 THEN
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- user parent set: the user's ONLY inheritance becomes group.<p_group>
-- (global, permanent), and luckperms_players.primary_group becomes p_group.
-- Replaces every existing user group.* node (any server/world/contexts/expiry)
-- atomically; the stored primary group alone grants nothing, so setting only
-- luckperms_players (the old behaviour) changed nothing on readback.
-- Target group must exist ('default' always allowed).
-- An offline call (empty p_username) preserves a known stored username
-- under EITHER UUID spelling: it is captured before the undashed players
-- row is consolidated away, otherwise a name stored only under the
-- undashed spelling was lost and replaced by the 'null' placeholder.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_set_user_parent;
DELIMITER //
CREATE PROCEDURE beichen_perms_set_user_parent(
    IN p_uuid VARCHAR(64),
    IN p_username VARCHAR(64),
    IN p_group VARCHAR(128)
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_plain VARCHAR(32) DEFAULT '';
    DECLARE v_dashed VARCHAR(36) DEFAULT '';
    DECLARE v_lock_u VARCHAR(64) DEFAULT '';
    DECLARE v_lock_g VARCHAR(64) DEFAULT '';
    DECLARE v_existing_username VARCHAR(64) DEFAULT '';
    DECLARE v_username VARCHAR(64) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock_g <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_g); END IF;
        IF v_lock_u <> '' THEN SET v_rel = RELEASE_LOCK(v_lock_u); END IF;
        RESIGNAL;
    END;

    SET v_plain = REPLACE(LOWER(p_uuid), '-', '');
    IF CHAR_LENGTH(v_plain) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: uuid invalido';
    END IF;
    SET v_dashed = CONCAT(SUBSTRING(v_plain, 1, 8), '-', SUBSTRING(v_plain, 9, 4), '-',
                          SUBSTRING(v_plain, 13, 4), '-', SUBSTRING(v_plain, 17, 4), '-',
                          SUBSTRING(v_plain, 21, 12));
    -- Lock order is always user lock then group lock; group procedures take
    -- only the group lock, so no lock-order cycle is possible.
    SET v_lock_u = CONCAT('becp_u_', LEFT(MD5(v_plain), 32));
    IF COALESCE(GET_LOCK(v_lock_u, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;
    SET v_lock_g = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock_g, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF LOWER(p_group) <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo destino no existe';
    END IF;
    -- Capture any known username BEFORE consolidating the undashed row
    -- away below: dashed spelling first, then undashed, skipping the
    -- 'null' placeholder an earlier offline insert may have stored.
    SET v_existing_username = COALESCE((
        SELECT username FROM luckperms_players WHERE uuid = v_dashed LIMIT 1), '');
    IF v_existing_username IN ('', 'null') THEN
        SET v_existing_username = COALESCE((
            SELECT username FROM luckperms_players WHERE uuid = v_plain LIMIT 1), '');
    END IF;
    SET v_username = IF(p_username <> '', p_username,
                        IF(v_existing_username <> '', v_existing_username, 'null'));
    DELETE FROM luckperms_user_permissions
     WHERE uuid IN (v_plain, v_dashed)
       AND LEFT(LOWER(permission), 6) = 'group.';
    INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
    VALUES (v_dashed, CONCAT('group.', LOWER(p_group)), 1, 'global', 'global', 0, '{}');
    DELETE FROM luckperms_players WHERE uuid = v_plain AND v_plain <> v_dashed;
    INSERT INTO luckperms_players (uuid, username, primary_group)
    VALUES (v_dashed, v_username, LOWER(p_group))
    ON DUPLICATE KEY UPDATE
        username = VALUES(username),
        primary_group = VALUES(primary_group);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock_g);
    SET v_rel = RELEASE_LOCK(v_lock_u);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- user meta set: atomically replace rows matching p_match_prefix (prefix./suffix./meta.)
-- in the exact (server, world, contexts) scope and insert p_permission.
-- p_only_temp = 1 restricts deletion to temporary rows (expiry <> 0).
-- Fail-closed: rejects empty/non-meta match prefixes or mismatched p_permission.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_set_user_meta;
DELIMITER //
CREATE PROCEDURE beichen_perms_set_user_meta(
    IN p_uuid VARCHAR(64),
    IN p_match_prefix VARCHAR(256),
    IN p_permission VARCHAR(512),
    IN p_value TINYINT,
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_expiry BIGINT,
    IN p_contexts TEXT,
    IN p_only_temp TINYINT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_plain VARCHAR(32) DEFAULT '';
    DECLARE v_dashed VARCHAR(36) DEFAULT '';
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_pat VARCHAR(256) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_plain = REPLACE(LOWER(p_uuid), '-', '');
    IF CHAR_LENGTH(v_plain) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: uuid invalido';
    END IF;
    SET v_pat = LOWER(p_match_prefix);
    IF NOT (LEFT(v_pat, 7) IN ('prefix.', 'suffix.') OR LEFT(v_pat, 5) = 'meta.') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: prefijo de meta no valido';
    END IF;
    IF CHAR_LENGTH(p_permission) <= CHAR_LENGTH(v_pat)
       OR LEFT(LOWER(p_permission), CHAR_LENGTH(v_pat)) <> v_pat THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: nodo meta incompatible con prefijo';
    END IF;
    SET v_dashed = CONCAT(SUBSTRING(v_plain, 1, 8), '-', SUBSTRING(v_plain, 9, 4), '-',
                          SUBSTRING(v_plain, 13, 4), '-', SUBSTRING(v_plain, 17, 4), '-',
                          SUBSTRING(v_plain, 21, 12));
    SET v_lock = CONCAT('becp_u_', LEFT(MD5(v_plain), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    DELETE FROM luckperms_user_permissions
     WHERE uuid IN (v_plain, v_dashed)
       AND LEFT(LOWER(permission), CHAR_LENGTH(v_pat)) = v_pat
       AND server = p_server AND world = p_world AND contexts = p_contexts
       AND (p_only_temp = 0 OR expiry <> 0);
    INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
    VALUES (v_dashed, p_permission, p_value, p_server, p_world, p_expiry, p_contexts);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- user meta clear: delete user meta/prefix/suffix rows matching p_match_prefix
-- (prefix.*, suffix.*, meta.*, or exact sentinel 'ALL_META') in the exact
-- (server, world, contexts) scope. Idempotent; bumps revision only if rows deleted.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_clear_user_meta;
DELIMITER //
CREATE PROCEDURE beichen_perms_clear_user_meta(
    IN p_uuid VARCHAR(64),
    IN p_match_prefix VARCHAR(256),
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_contexts TEXT,
    IN p_only_temp TINYINT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_plain VARCHAR(32) DEFAULT '';
    DECLARE v_dashed VARCHAR(36) DEFAULT '';
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_pat VARCHAR(256) DEFAULT '';
    DECLARE v_n INT DEFAULT 0;
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_plain = REPLACE(LOWER(p_uuid), '-', '');
    IF CHAR_LENGTH(v_plain) <> 32 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: uuid invalido';
    END IF;
    SET v_pat = LOWER(p_match_prefix);
    IF p_match_prefix <> 'ALL_META'
       AND NOT (LEFT(v_pat, 7) IN ('prefix.', 'suffix.') OR LEFT(v_pat, 5) = 'meta.') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: prefijo de meta no valido';
    END IF;
    SET v_dashed = CONCAT(SUBSTRING(v_plain, 1, 8), '-', SUBSTRING(v_plain, 9, 4), '-',
                          SUBSTRING(v_plain, 13, 4), '-', SUBSTRING(v_plain, 17, 4), '-',
                          SUBSTRING(v_plain, 21, 12));
    SET v_lock = CONCAT('becp_u_', LEFT(MD5(v_plain), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF p_match_prefix = 'ALL_META' THEN
        DELETE FROM luckperms_user_permissions
         WHERE uuid IN (v_plain, v_dashed)
           AND (LEFT(LOWER(permission), 7) IN ('prefix.', 'suffix.') OR LEFT(LOWER(permission), 5) = 'meta.')
           AND server = p_server AND world = p_world AND contexts = p_contexts
           AND (p_only_temp = 0 OR expiry <> 0);
    ELSE
        DELETE FROM luckperms_user_permissions
         WHERE uuid IN (v_plain, v_dashed)
           AND LEFT(LOWER(permission), CHAR_LENGTH(v_pat)) = v_pat
           AND server = p_server AND world = p_world AND contexts = p_contexts
           AND (p_only_temp = 0 OR expiry <> 0);
    END IF;
    SET v_n = ROW_COUNT();
    IF v_n > 0 THEN
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group meta set: atomically replace rows matching p_match_prefix (prefix./suffix./meta.)
-- in the exact (server, world, contexts) scope and insert p_permission.
-- Non-'default' groups must exist in luckperms_groups.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_set_group_meta;
DELIMITER //
CREATE PROCEDURE beichen_perms_set_group_meta(
    IN p_group VARCHAR(128),
    IN p_match_prefix VARCHAR(256),
    IN p_permission VARCHAR(512),
    IN p_value TINYINT,
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_expiry BIGINT,
    IN p_contexts TEXT,
    IN p_only_temp TINYINT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_pat VARCHAR(256) DEFAULT '';
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_pat = LOWER(p_match_prefix);
    IF NOT (LEFT(v_pat, 7) IN ('prefix.', 'suffix.') OR LEFT(v_pat, 5) = 'meta.') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: prefijo de meta no valido';
    END IF;
    IF CHAR_LENGTH(p_permission) <= CHAR_LENGTH(v_pat)
       OR LEFT(LOWER(p_permission), CHAR_LENGTH(v_pat)) <> v_pat THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: nodo meta incompatible con prefijo';
    END IF;
    SET v_lock = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF LOWER(p_group) <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: el grupo destino no existe';
    END IF;
    DELETE FROM luckperms_group_permissions
     WHERE LOWER(name) = LOWER(p_group)
       AND LEFT(LOWER(permission), CHAR_LENGTH(v_pat)) = v_pat
       AND server = p_server AND world = p_world AND contexts = p_contexts
       AND (p_only_temp = 0 OR expiry <> 0);
    INSERT INTO luckperms_group_permissions (name, permission, value, server, world, expiry, contexts)
    VALUES (LOWER(p_group), p_permission, p_value, p_server, p_world, p_expiry, p_contexts);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group meta clear: delete group meta/prefix/suffix rows matching p_match_prefix
-- (prefix.*, suffix.*, meta.*, or exact sentinel 'ALL_META') in the exact
-- (server, world, contexts) scope. Idempotent; bumps revision only if rows deleted.
-- ---------------------------------------------------------------------------
DROP PROCEDURE IF EXISTS beichen_perms_clear_group_meta;
DELIMITER //
CREATE PROCEDURE beichen_perms_clear_group_meta(
    IN p_group VARCHAR(128),
    IN p_match_prefix VARCHAR(256),
    IN p_server VARCHAR(256),
    IN p_world VARCHAR(256),
    IN p_contexts TEXT,
    IN p_only_temp TINYINT
)
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock VARCHAR(64) DEFAULT '';
    DECLARE v_pat VARCHAR(256) DEFAULT '';
    DECLARE v_n INT DEFAULT 0;
    DECLARE v_rel INT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        IF v_lock <> '' THEN SET v_rel = RELEASE_LOCK(v_lock); END IF;
        RESIGNAL;
    END;

    SET v_pat = LOWER(p_match_prefix);
    IF p_match_prefix <> 'ALL_META'
       AND NOT (LEFT(v_pat, 7) IN ('prefix.', 'suffix.') OR LEFT(v_pat, 5) = 'meta.') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: prefijo de meta no valido';
    END IF;
    SET v_lock = CONCAT('becp_g_', LEFT(MD5(LOWER(p_group)), 32));
    IF COALESCE(GET_LOCK(v_lock, 5), 0) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: bloqueo ocupado, reintenta';
    END IF;

    START TRANSACTION;
    IF p_match_prefix = 'ALL_META' THEN
        DELETE FROM luckperms_group_permissions
         WHERE LOWER(name) = LOWER(p_group)
           AND (LEFT(LOWER(permission), 7) IN ('prefix.', 'suffix.') OR LEFT(LOWER(permission), 5) = 'meta.')
           AND server = p_server AND world = p_world AND contexts = p_contexts
           AND (p_only_temp = 0 OR expiry <> 0);
    ELSE
        DELETE FROM luckperms_group_permissions
         WHERE LOWER(name) = LOWER(p_group)
           AND LEFT(LOWER(permission), CHAR_LENGTH(v_pat)) = v_pat
           AND server = p_server AND world = p_world AND contexts = p_contexts
           AND (p_only_temp = 0 OR expiry <> 0);
    END IF;
    SET v_n = ROW_COUNT();
    IF v_n > 0 THEN
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;
