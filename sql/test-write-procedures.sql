-- beichen-perms write-procedures semantics test (DISPOSABLE MariaDB only).
--
-- Run from the repository root with the mariadb client against a throwaway
-- server (it creates `beichen_perms_test` and refuses an existing database):
--   mariadb -u root -p < sql/test-write-procedures.sql
-- It SOURCEs sql/write-procedures.sql (the exact operator install file) into
-- the disposable database, builds a minimal luckperms_* schema with the
-- columns the procedures and the guest loader use, then exercises every
-- procedure through plain CALL and through a SQL PREPARE/CALL (the same
-- prepare+execute shape the mysql_async host driver uses), asserting row
-- counts, values, expiries, primary groups and the revision counter.
-- Any failed assertion aborts with a SIGNAL (error 1644); success ends with
-- 'TODO OK'. Syntax follows MariaDB/MySQL docs for CREATE PROCEDURE,
-- DECLARE HANDLER, SIGNAL, GET_LOCK and PREPARE/EXECUTE.
--
-- Manual concurrency check (needs a second terminal, same disposable DB):
--   A: SET @k = CONCAT('becp_u_', LEFT(MD5('123e4567e89b12d3a456426614174000'), 32));
--      SELECT GET_LOCK(@k, 0);            -- holds Ana's writer lock
--   B: CALL beichen_perms_set_user_permission('123e4567-e89b-12d3-a456-426614174000',
--        'app.lock', 1, 'global', 'global', 0, '{}');
--      -- must wait ~5s then fail 'bloqueo ocupado' (rollback, nothing written)
--   A: SELECT RELEASE_LOCK(@k);
--   B: repeat the CALL -- now succeeds. Cross-holder calls never block.

CREATE DATABASE beichen_perms_test CHARACTER SET utf8mb4;
USE beichen_perms_test;

-- Minimal schema matching the columns used by the procedures/loader.
CREATE TABLE luckperms_groups (
    name VARCHAR(64) NOT NULL PRIMARY KEY
) ENGINE = InnoDB;
CREATE TABLE luckperms_players (
    uuid VARCHAR(36) NOT NULL PRIMARY KEY,
    username VARCHAR(16) NOT NULL,
    primary_group VARCHAR(64) DEFAULT NULL
) ENGINE = InnoDB;
CREATE TABLE luckperms_user_permissions (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    uuid VARCHAR(36) NOT NULL,
    permission VARCHAR(200) NOT NULL,
    value BOOLEAN NOT NULL,
    server VARCHAR(64) NOT NULL,
    world VARCHAR(64) NOT NULL,
    expiry BIGINT NOT NULL,
    contexts TEXT NOT NULL,
    INDEX idx_uuid (uuid)
) ENGINE = InnoDB;
CREATE TABLE luckperms_group_permissions (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    permission VARCHAR(200) NOT NULL,
    value BOOLEAN NOT NULL,
    server VARCHAR(64) NOT NULL,
    world VARCHAR(64) NOT NULL,
    expiry BIGINT NOT NULL,
    contexts TEXT NOT NULL,
    INDEX idx_name (name)
) ENGINE = InnoDB;

SOURCE sql/write-procedures.sql;

INSERT INTO luckperms_groups (name) VALUES ('default'), ('vip'), ('donor'), ('staff');

DELIMITER //
CREATE PROCEDURE tp_assert(p_cond INT, p_msg VARCHAR(512))
BEGIN
    IF NOT COALESCE(p_cond, 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = p_msg;
    END IF;
END//
CREATE PROCEDURE tp_expect_fail_parent_set(p_uuid VARCHAR(64), p_username VARCHAR(64), p_group VARCHAR(128), p_msg VARCHAR(512))
BEGIN
    DECLARE v_err INT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET v_err = 1;
    CALL beichen_perms_set_user_parent(p_uuid, p_username, p_group);
    CALL tp_assert(v_err = 1, p_msg);
END//
CREATE PROCEDURE tp_expect_fail_delete_group(p_group VARCHAR(128), p_msg VARCHAR(512))
BEGIN
    DECLARE v_err INT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET v_err = 1;
    CALL beichen_perms_delete_group(p_group);
    CALL tp_assert(v_err = 1, p_msg);
END//
CREATE PROCEDURE tp_expect_fail_set_user(p_uuid VARCHAR(64), p_msg VARCHAR(512))
BEGIN
    DECLARE v_err INT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET v_err = 1;
    CALL beichen_perms_set_user_permission(p_uuid, 'app.x', 1, 'global', 'global', 0, '{}');
    CALL tp_assert(v_err = 1, p_msg);
END//
DELIMITER ;

SET @ana = '123e4567-e89b-12d3-a456-426614174000';
SET @beto_dashed = '89abcdef-0123-4567-89ab-cdef01234567';
SET @beto_plain = '89abcdef0123456789abcdef01234567';
SET @offline_u = 'abcdef01-2345-6789-abcd-ef0123456789';
SET @rev = (SELECT revision FROM beichen_permission_revision WHERE id = 1);

SELECT '--- 1 set permanent true, then replace with temp deny, then permanent grant';
CALL beichen_perms_set_user_permission(@ana, 'app.join', 1, 'global', 'global', 0, '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 1, 'S1 una fila');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev + 1, 'S1 revision +1');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@ana, 'app.join', 0, 'global', 'global', 2000000000, '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 1, 'S2 reemplazo temp: una sola fila (sin resurreccion)');
CALL tp_assert((SELECT expiry FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 2000000000, 'S2 expiry temp');
CALL tp_assert((SELECT value FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 0, 'S2 valor deny');
SET @rev = @rev + 1;
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S2 revision +1');
CALL beichen_perms_set_user_permission(@ana, 'app.join', 1, 'global', 'global', 0, '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 1, 'S3 reemplazo permanente: una sola fila');
CALL tp_assert((SELECT expiry FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 0, 'S3 expiry permanente');
SET @rev = @rev + 1;

SELECT '--- 2 contexts coexist; unset is exact-context and idempotent';
CALL beichen_perms_set_user_permission(@ana, 'app.join', 0, 'hub', 'global', 2000000000, '{"gamemode":"survival"}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 2, 'S4 contexto distinto coexiste');
SET @rev = @rev + 1;
CALL beichen_perms_unset_user_permission(@ana, 'app.join', 'hub', 'global', '{"gamemode":"survival"}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'app.join') = 1, 'S5 unset de contexto');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev + 1, 'S5 revision +1');
SET @rev = @rev + 1;
CALL beichen_perms_unset_user_permission(@ana, 'app.join', 'hub', 'global', '{"gamemode":"survival"}');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S6 unset repetido no-op: sin bump');

SELECT '--- 3 legacy undashed uuid row is consolidated by a dashed-uuid set';
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@beto_plain, 'app.legacy', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_user_permission(@beto_dashed, 'app.legacy', 0, 'global', 'global', 0, '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @beto_plain AND permission = 'app.legacy') = 1, 'S7 una sola fila entre ambas grafias');
CALL tp_assert((SELECT uuid FROM luckperms_user_permissions WHERE permission = 'app.legacy') = @beto_dashed, 'S7 consolidado con guiones');
SET @rev = @rev + 1;

SELECT '--- 4 group permission set replaces, unset removes';
CALL beichen_perms_set_group_permission('vip', 'app.vipkit', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_group_permission('VIP', 'app.vipkit', 0, 'global', 'global', 2000000000, '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE LOWER(name) = 'vip' AND permission = 'app.vipkit') = 1, 'S8 grupo: reemplazo una fila');
CALL tp_assert((SELECT value FROM luckperms_group_permissions WHERE permission = 'app.vipkit') = 0, 'S8 grupo: deny');
CALL beichen_perms_unset_group_permission('vip', 'app.vipkit', 'global', 'global', '{}');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE permission = 'app.vipkit') = 0, 'S8 grupo: unset');
SET @rev = @rev + 3;

SELECT '--- 5 parent set: sole global parent + stored primary, atomic on failure, offline uuid safe';
CALL beichen_perms_set_user_permission(@ana, 'group.vip', 1, 'global', 'global', 2000000000, '{}');
CALL beichen_perms_set_user_permission(@ana, 'group.staff', 1, 'hub', 'global', 0, '{}');
SET @rev = @rev + 2;
CALL beichen_perms_set_user_parent(@ana, 'Ana', 'vip');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND LEFT(LOWER(permission), 6) = 'group.') = 1, 'S9 parent set deja un unico padre');
CALL tp_assert((SELECT permission FROM luckperms_user_permissions WHERE uuid = @ana AND LEFT(LOWER(permission), 6) = 'group.') = 'group.vip', 'S9 padre vip');
CALL tp_assert((SELECT expiry FROM luckperms_user_permissions WHERE uuid = @ana AND LEFT(LOWER(permission), 6) = 'group.') = 0, 'S9 padre permanente global');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @ana) = 'vip', 'S9 primary_group almacenado');
SET @rev = @rev + 1;
CALL tp_expect_fail_parent_set(@ana, 'Ana', 'fantasma', 'S10 grupo destino inexistente debe fallar');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @ana AND permission = 'group.vip') = 1, 'S10 sin borrado parcial tras el fallo');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S10 fallo sin bump');
CALL beichen_perms_set_user_parent(@ana, '', 'donor');
CALL tp_assert((SELECT permission FROM luckperms_user_permissions WHERE uuid = @ana AND LEFT(LOWER(permission), 6) = 'group.') = 'group.donor', 'S11 padre unico donor');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @ana) = 'donor', 'S11 primary donor');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @ana) = 'Ana', 'S11 offline empty username preserva username existente');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_parent(@offline_u, '', 'vip');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @offline_u) = 'null', 'S11b nuevo usuario offline usa placeholder seguro');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @offline_u) = 'vip', 'S11b nuevo usuario offline primary_group vip');
SET @rev = @rev + 1;

SELECT '--- 6 group create/delete: idempotent, in-use refused, own rows cleaned';
CALL beichen_perms_create_group('newg');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_groups WHERE name = 'newg') = 1, 'S12 create');
SET @rev = @rev + 1;
CALL beichen_perms_create_group('newg');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S12 create repetido sin bump');
CALL beichen_perms_set_group_permission('newg', 'app.newg', 1, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_delete_group('newg');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_groups WHERE name = 'newg') = 0, 'S13 delete');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE name = 'newg') = 0, 'S13 filas propias limpiadas (no resucitan al recrear)');
SET @rev = @rev + 1;
CALL tp_expect_fail_delete_group('donor', 'S14 borrar grupo en uso (padre+primario) debe fallar');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_groups WHERE name = 'donor') = 1, 'S14 grupo en uso intacto');
CALL tp_expect_fail_delete_group('default', 'S15 default nunca se borra');
CALL beichen_perms_delete_group('fantasma');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S14-16 rechazos/no-ops sin bump');

SELECT '--- 7 prepared CALL (driver shape) + invalid uuid refusal';
SET @p1 = @ana; SET @p2 = 'app.prepared'; SET @p3 = '1'; SET @p4 = 'global';
SET @p5 = 'global'; SET @p6 = '0'; SET @p7 = '{}';
PREPARE stmt FROM 'CALL beichen_perms_set_user_permission(?,?,?,?,?,?,?)';
EXECUTE stmt USING @p1, @p2, @p3, @p4, @p5, @p6, @p7;
DEALLOCATE PREPARE stmt;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE permission = 'app.prepared' AND value = 1) = 1, 'S17 CALL preparado aplica');
SET @rev = @rev + 1;
CALL tp_expect_fail_set_user('corto', 'S18 uuid invalido debe fallar');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S17-18 revision final coherente');

SELECT 'TODO OK: semantica de procedimientos verificada' AS resultado;
SELECT revision FROM beichen_permission_revision WHERE id = 1;
