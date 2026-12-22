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
CREATE PROCEDURE tp_expect_fail_user_perm(p_uuid VARCHAR(64), p_perm VARCHAR(512), p_value TINYINT, p_msg VARCHAR(512))
BEGIN
    DECLARE v_err INT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET v_err = 1;
    CALL beichen_perms_set_user_permission(p_uuid, p_perm, p_value, 'global', 'global', 0, '{}');
    CALL tp_assert(v_err = 1, p_msg);
END//
CREATE PROCEDURE tp_expect_fail_group_perm(p_group VARCHAR(128), p_perm VARCHAR(512), p_value TINYINT, p_msg VARCHAR(512))
BEGIN
    DECLARE v_err INT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET v_err = 1;
    CALL beichen_perms_set_group_permission(p_group, p_perm, p_value, 'global', 'global', 0, '{}');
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

SELECT '--- 8 offline parent set/remove: undashed username preserved, stale primary repaired, parent-add vs group-delete guard';
SET @caro = '345e4567-e89b-12d3-a456-426614174001';
SET @caro_plain = REPLACE(@caro, '-', '');
SET @dan = '445e4567-e89b-12d3-a456-426614174002';
SET @dan_plain = REPLACE(@dan, '-', '');
SET @eve = '545e4567-e89b-12d3-a456-426614174003';
SET @eve_plain = REPLACE(@eve, '-', '');
SET @fred = '645e4567-e89b-12d3-a456-426614174004';
SET @fred_plain = REPLACE(@fred, '-', '');
SET @gina = '745e4567-e89b-12d3-a456-426614174005';
SET @hugo = '845e4567-e89b-12d3-a456-426614174006';
SET @hugo_plain = REPLACE(@hugo, '-', '');
SET @ivy = '945e4567-e89b-12d3-a456-426614174007';
SET @ivy_plain = REPLACE(@ivy, '-', '');

-- S19: username stored ONLY under the undashed spelling must survive an
-- offline (empty-username) parent set called with the dashed spelling.
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@caro_plain, 'Caro', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@caro_plain, 'group.vip', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_user_parent(@caro, '', 'donor');
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @caro_plain) = 1, 'S19 una sola fila de jugador entre ambas grafias');
CALL tp_assert((SELECT uuid FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @caro_plain) = @caro, 'S19 consolidado con guiones');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @caro) = 'Caro', 'S19 username solo-undashed preservado (no null)');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @caro) = 'donor', 'S19 primary donor');
CALL tp_assert((SELECT permission FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @caro_plain) = 'group.donor', 'S19 unico padre donor');

-- S20: reverse spellings -- username only under dashed, input undashed.
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@dan, 'Dan', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@dan, 'group.vip', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_user_parent(@dan_plain, '', 'staff');
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @dan_plain) = 1, 'S20 una sola fila de jugador');
CALL tp_assert((SELECT uuid FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @dan_plain) = @dan, 'S20 consolidado con guiones');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @dan) = 'Dan', 'S20 username dashed preservado con input undashed');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @dan) = 'staff', 'S20 primary staff');

-- S21: dashed row holds only the null placeholder, plain row holds the real
-- name: the real name wins offline; an explicit name always wins.
INSERT INTO luckperms_players (uuid, username, primary_group)
VALUES (@eve, 'null', 'vip'), (@eve_plain, 'EveReal', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@eve_plain, 'group.vip', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_user_parent(@eve_plain, '', 'donor');
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @eve_plain) = 1, 'S21 filas duplicadas consolidadas');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @eve) = 'EveReal', 'S21 nombre real undashed gana sobre placeholder null dashed');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @eve) = 'donor', 'S21 primary donor');
CALL beichen_perms_set_user_parent(@eve, 'EveNew', 'vip');
SET @rev = @rev + 1;
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @eve) = 'EveNew', 'S21 username explicito siempre gana');

-- S22: parent remove repairs a stale stored primary in the same transaction
-- (first remaining global true parent in resolver order, else default),
-- called with either spelling; removing a non-primary or a merely scoped
-- membership leaves the stored primary alone.
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@fred, 'Fred', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@fred, 'group.vip', 1, 'global', 'global', 0, '{}'),
       (@fred, 'group.donor', 1, 'global', 'global', 0, '{}'),
       (@fred, 'group.staff', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_unset_user_permission(@fred_plain, 'group.vip', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @fred) = 'donor', 'S22 primary reparado a donor (primer global restante)');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @fred) = 'Fred', 'S22 username preservado en parent remove');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @fred AND LEFT(LOWER(permission), 6) = 'group.') = 2, 'S22 quedan donor y staff');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S22 reparacion sin bump extra');
CALL beichen_perms_unset_user_permission(@fred, 'group.donor', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @fred) = 'staff', 'S22 primary reparado a staff');
CALL beichen_perms_unset_user_permission(@fred_plain, 'group.staff', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @fred) = 'default', 'S22 sin padres globales restantes: primary default');
CALL beichen_perms_set_user_parent(@fred, 'Fred', 'vip');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@fred, 'group.donor', 1, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_unset_user_permission(@fred, 'group.donor', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @fred) = 'vip', 'S22 quitar un padre no-primario no mueve el primario');
CALL beichen_perms_set_user_permission(@fred, 'group.vip', 1, 'hub', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_unset_user_permission(@fred, 'group.vip', 'hub', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @fred) = 'vip', 'S22 quitar la membresia scoped no mueve el primario global');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE uuid = @fred AND permission = 'group.vip' AND server = 'global') = 1, 'S22 membresia global intacta tras unset scoped');

-- S23: replacing a true global membership with a deny also repairs primary.
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@gina, 'Gina', 'staff');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@gina, 'group.staff', 1, 'global', 'global', 0, '{}'),
       (@gina, 'group.vip', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_set_user_permission(@gina, 'group.staff', 0, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT value FROM luckperms_user_permissions WHERE uuid = @gina AND permission = 'group.staff') = 0, 'S23 deny aplicado');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @gina) = 'vip', 'S23 primary reparado a vip tras deny');

-- S24: user parent add vs group delete -- after the delete, neither a parent
-- add nor a parent set may resurrect the group as a dangling node.
CALL beichen_perms_create_group('newg');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@hugo, 'group.newg', 1, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_expect_fail_delete_group('newg', 'S24 borrar grupo heredado por parent add de usuario debe fallar');
CALL beichen_perms_unset_user_permission(@hugo_plain, 'group.newg', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL beichen_perms_delete_group('newg');
SET @rev = @rev + 1;
CALL tp_expect_fail_user_perm(@hugo, 'group.newg', 1, 'S24 parent add a grupo borrado debe fallar');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @hugo_plain AND permission = 'group.newg') = 0, 'S24 sin nodo colgante resucitado');
CALL tp_expect_fail_parent_set(@hugo_plain, '', 'newg', 'S24 parent set a grupo borrado debe fallar (grafia undashed)');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S24 rechazos sin bump');

-- S25: group parent add vs group delete, same guard for the group holder.
CALL beichen_perms_create_group('parentg');
SET @rev = @rev + 1;
CALL beichen_perms_create_group('childg');
SET @rev = @rev + 1;
CALL beichen_perms_set_group_permission('parentg', 'group.childg', 1, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_expect_fail_delete_group('childg', 'S25 borrar grupo heredado por otro grupo debe fallar');
CALL beichen_perms_unset_group_permission('parentg', 'group.childg', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL beichen_perms_delete_group('childg');
SET @rev = @rev + 1;
CALL tp_expect_fail_group_perm('parentg', 'group.childg', 1, 'S25 parent add de grupo a destino borrado debe fallar');
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE name = 'parentg' AND permission = 'group.childg') = 0, 'S25 sin nodo de grupo colgante resucitado');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S25 rechazos sin bump');

-- S26: parent remove via dashed input repairs a players row that exists
-- only under the undashed spelling, preserving its username.
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@ivy_plain, 'IvyPlain', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@ivy_plain, 'group.vip', 1, 'global', 'global', 0, '{}'),
       (@ivy_plain, 'group.donor', 1, 'global', 'global', 0, '{}');
CALL beichen_perms_unset_user_permission(@ivy, 'group.vip', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_players WHERE REPLACE(uuid, '-', '') = @ivy_plain) = 1, 'S26 una sola fila de jugador');
CALL tp_assert((SELECT username FROM luckperms_players WHERE uuid = @ivy_plain) = 'IvyPlain', 'S26 username undashed preservado');
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @ivy_plain) = 'donor', 'S26 primary reparado en la fila undashed');

-- S27: primary-group repair follows settle_primary resolver order:
-- temporary parents beat permanent parents, and sooner expiry beats later expiry
-- (both on unset and on deny replacement).
SET @jules = 'a45e4567-e89b-12d3-a456-426614174008';
INSERT INTO luckperms_players (uuid, username, primary_group) VALUES (@jules, 'Jules', 'vip');
INSERT INTO luckperms_user_permissions (uuid, permission, value, server, world, expiry, contexts)
VALUES (@jules, 'group.vip', 1, 'global', 'global', 0, '{}'),
       (@jules, 'group.donor', 1, 'global', 'global', 0, '{}'),
       (@jules, 'group.staff', 1, 'global', 'global', 2000000000, '{}');
CALL beichen_perms_unset_user_permission(@jules, 'group.vip', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @jules) = 'staff', 'S27 primary reparado a padre temporal staff sobre permanente donor');
-- Add two temporary parents (later 'default' sorts earlier by name than sooner 'vip'),
-- then deny staff: sooner expiry ('vip') must win over later temp ('default') and permanent ('donor').
CALL beichen_perms_set_user_permission(@jules, 'group.default', 1, 'global', 'global', 2100000000, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@jules, 'group.vip', 1, 'global', 'global', 1900000000, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@jules, 'group.staff', 0, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_assert((SELECT primary_group FROM luckperms_players WHERE uuid = @jules) = 'vip', 'S27 deny repara primary al temporal mas proximo vip antes que default y donor');

-- S28: deny group.<target> takes target group lock, requires target to exist,
-- and still blocks delete_group until unset; two-group canonical locks work
-- in both directions and for self-reference.
CALL beichen_perms_create_group('denyg');
SET @rev = @rev + 1;
CALL beichen_perms_set_user_permission(@hugo, 'group.denyg', 0, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_expect_fail_delete_group('denyg', 'S28 borrar grupo con deny de usuario debe fallar');
CALL beichen_perms_unset_user_permission(@hugo, 'group.denyg', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL beichen_perms_set_group_permission('parentg', 'group.denyg', 0, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_set_group_permission('denyg', 'group.parentg', 1, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL beichen_perms_set_group_permission('denyg', 'group.denyg', 0, 'global', 'global', 0, '{}');
SET @rev = @rev + 1;
CALL tp_expect_fail_delete_group('denyg', 'S28 borrar grupo con deny de otro grupo debe fallar');
CALL beichen_perms_unset_group_permission('parentg', 'group.denyg', 'global', 'global', '{}');
SET @rev = @rev + 1;
CALL beichen_perms_delete_group('denyg');
SET @rev = @rev + 1;
CALL tp_expect_fail_user_perm(@hugo, 'group.denyg', 0, 'S28 deny de usuario a grupo borrado debe fallar');
CALL tp_expect_fail_group_perm('parentg', 'group.denyg', 0, 'S28 deny de grupo a destino borrado debe fallar');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S19-28 revision coherente (una por escritura efectiva)');

-- S29: user/group meta set & clear (atomic replace, only_temp flag, exact context scoping, revision bumps).
CALL beichen_perms_set_user_meta(@hugo, 'prefix.', 'prefix.10.&7Old ', 1, 'global', 'global', 0, '{}', 0);
SET @rev = @rev + 1;
CALL beichen_perms_set_user_meta(@hugo, 'prefix.', 'prefix.50.&6New ', 1, 'global', 'global', 0, '{}', 0);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @hugo_plain AND LEFT(LOWER(permission), 7) = 'prefix.') = 1, 'S29 set_user_meta reemplaza prefijo anterior');
CALL beichen_perms_set_user_meta(@hugo, 'meta.badge.', 'meta.badge.perm', 1, 'global', 'global', 0, '{}', 0);
SET @rev = @rev + 1;
CALL beichen_perms_set_user_meta(@hugo, 'meta.badge.', 'meta.badge.temp', 1, 'global', 'global', 2000000000, '{}', 1);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @hugo_plain AND LEFT(LOWER(permission), 11) = 'meta.badge.') = 2, 'S29 only_temp=1 conserva meta permanente');
CALL beichen_perms_clear_user_meta(@hugo, 'meta.badge.', 'global', 'global', '{}', 1);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @hugo_plain AND permission = 'meta.badge.perm') = 1, 'S29 clear only_temp=1 conserva permanente');
CALL beichen_perms_clear_user_meta(@hugo, 'ALL_META', 'global', 'global', '{}', 0);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_user_permissions WHERE REPLACE(uuid, '-', '') = @hugo_plain AND (LEFT(LOWER(permission), 7) IN ('prefix.', 'suffix.') OR LEFT(LOWER(permission), 5) = 'meta.')) = 0, 'S29 ALL_META limpia prefijos/sufijos/meta');
-- No-op clear does not bump revision.
CALL beichen_perms_clear_user_meta(@hugo, 'ALL_META', 'global', 'global', '{}', 0);
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S29 clear vacio sin bump');
-- Group meta set/clear round-trip.
CALL beichen_perms_set_group_meta('parentg', 'suffix.', 'suffix.10. old', 1, 'global', 'global', 0, '{}', 0);
SET @rev = @rev + 1;
CALL beichen_perms_set_group_meta('parentg', 'suffix.', 'suffix.20. new', 1, 'global', 'global', 0, '{}', 0);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE name = 'parentg' AND LEFT(LOWER(permission), 7) = 'suffix.') = 1, 'S29 set_group_meta reemplaza sufijo anterior');
CALL beichen_perms_clear_group_meta('parentg', 'suffix.', 'global', 'global', '{}', 0);
SET @rev = @rev + 1;
CALL tp_assert((SELECT COUNT(*) FROM luckperms_group_permissions WHERE name = 'parentg' AND LEFT(LOWER(permission), 7) = 'suffix.') = 0, 'S29 clear_group_meta elimina sufijo');
CALL tp_assert((SELECT revision FROM beichen_permission_revision WHERE id = 1) = @rev, 'S29 revision coherente');

SELECT 'TODO OK: semantica de procedimientos verificada' AS resultado;
SELECT revision FROM beichen_permission_revision WHERE id = 1;
