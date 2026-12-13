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
    DECLARE v_lock VARCHAR(64) DEFAULT '';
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
    INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
    VALUES (v_dashed, p_permission, p_value, p_server, p_world, p_expiry, p_contexts);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- user permission unset: delete (uuid, permission, server, world, contexts); idempotent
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
        INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
        UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    END IF;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock);
END//
DELIMITER ;

-- ---------------------------------------------------------------------------
-- group permission set: replace grant/deny for (group, permission, server, world, contexts)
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
    IF LOWER(p_group) <> 'default'
       AND NOT EXISTS (SELECT 1 FROM luckperms_groups WHERE LOWER(name) = LOWER(p_group)) THEN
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
    SET v_rel = RELEASE_LOCK(v_lock);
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
                  AND LOWER(SUBSTRING(permission, 7)) = LOWER(p_group)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'beichen-perms: grupo en uso (un usuario lo hereda)';
    END IF;
    IF EXISTS (SELECT 1 FROM luckperms_group_permissions
                WHERE LOWER(name) <> LOWER(p_group)
                  AND LEFT(LOWER(permission), 6) = 'group.'
                  AND LOWER(SUBSTRING(permission, 7)) = LOWER(p_group)) THEN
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
    DELETE FROM luckperms_user_permissions
     WHERE uuid IN (v_plain, v_dashed)
       AND LEFT(LOWER(permission), 6) = 'group.';
    INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
    VALUES (v_dashed, CONCAT('group.', LOWER(p_group)), 1, 'global', 'global', 0, '{}');
    DELETE FROM luckperms_players WHERE uuid = v_plain AND v_plain <> v_dashed;
    INSERT INTO luckperms_players (uuid, username, primary_group)
    VALUES (v_dashed, IF(p_username <> '', p_username, 'null'), LOWER(p_group))
    ON DUPLICATE KEY UPDATE
        username = IF(p_username <> '', p_username, username),
        primary_group = VALUES(primary_group);
    INSERT IGNORE INTO beichen_permission_revision (id, revision) VALUES (1, 0);
    UPDATE beichen_permission_revision SET revision = revision + 1 WHERE id = 1;
    COMMIT;
    SET v_rel = RELEASE_LOCK(v_lock_g);
    SET v_rel = RELEASE_LOCK(v_lock_u);
END//
DELIMITER ;
