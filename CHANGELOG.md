# Changelog

All notable changes to `beichen-perms` are documented in this file.

## [Unreleased]

### Added
- `/lp user|group <target> meta` subcommands: `info`, `set`, `settemp`, `unset`, `unsettemp`, `clear [all|meta|prefixes|suffixes]`, `setprefix`, `addprefix`, `addtempprefix`, `removeprefix`, `removetempprefix`, `clearprefixes`, `setsuffix`, `addsuffix`, `addtempsuffix`, `removesuffix`, `removetempsuffix`, and `clearsuffixes`, with quoted-string re-joining for prefixes/suffixes containing spaces, legacy color codes, MiniMessage tags, or Unicode emoticons, plus permission- and depth-aware tab completion.
- Canonical `user_meta_set`/`user_meta_clear`/`group_meta_set`/`group_meta_clear` stored procedures in `sql/write-procedures.sql` and `db-write-statements.example.toml` for atomic meta/prefix/suffix replace and clear operations. `addprefix`, `addsuffix`, `addtempprefix`, `addtempsuffix`, and exact `removeprefix`/`removesuffix` reuse the existing `permission_set`/`permission_unset` statements.
- `/lp` administration (`lp`, `luckperms`, `perm`, `perms`, `permission`, `permissions`): user/group info, check, tree, permission set/unset, parent add/remove/set, timed grants with durations and contexts, group create/delete, sync, verbose and a local editor view (no web backend, no network). Gated by `perms.inspect` / `perms.admin` / `perms.verbose` with Spanish player text and permission-aware tab completion.
- Writes go through operator-named prepared statements on the separate `db-write` connection (`[db] write-connection`, canonical statements in `db-write-statements.example.toml`); the read-only `db.query` authority is never broadened, and successful writes refresh affected snapshots.
- Permission `set` now replaces through operator-installed `SECURITY INVOKER` procedures (`sql/write-procedures.sql`): per-holder `GET_LOCK` serialization plus DELETE+INSERT of the exact natural key in one transaction, because the permission tables have no unique key for an upsert. `parent set` atomically replaces all `group.*` nodes with one global permanent parent and the stored primary group; `group delete` refuses in-use groups and otherwise removes the group's own rows too. Legacy undashed-UUID rows are consolidated. Every effective write bumps `beichen_permission_revision` in the same transaction. Async write errors are classified: server refusals are definitive, timeouts are reported as uncertain and re-read. Loader answers are generation-tagged, so stale pre-write reads can never publish. All six `/lp` aliases use OR command-permissions (`perms.inspect`/`perms.admin`/`perms.verbose`); `editor` renders local state without any web backend.

### Fixed
- `/lp` root gate now matches the host command tree for every alias: operators with no explicit `perms.*` verdict resolve the nodes through the declared `op` defaults in `[permissions]` (an explicit deny still wins over the default), and senders holding none of `perms.inspect`/`perms.admin`/`perms.verbose` are refused typed execution too — including `info`/`help` — instead of receiving a response for a command hidden from them.
- Offline `parent set` no longer loses a username stored only under the undashed UUID spelling (it is captured before the players row is consolidated to the dashed spelling), and removing a primary membership (`parent remove`, or replacing it with a deny) atomically repairs the stored `primary_group` to the first remaining global parent or `default`. Parent-add writes now take the target group's lock and require it to exist, so a group deleted concurrently cannot be resurrected as a dangling inheritance node. `info`/`tree`/`check`/`editor` for a user whose data is not loaded on this server (including right after an offline write evicted the cached entry) now report a cache miss instead of empty nodes or «sin establecer».

## [0.1.2] - 2026-12-09

### Fixed
- Unescape `\.`, `\/`, and `\$` sequences in `prefix.<priority>.<text>` and `suffix.<priority>.<text>` nodes, and canonicalize escaped/unescaped prefix/suffix keys and whitespace-padded `group.<name>` keys so deduplication and false-node cancellation behave consistently.
- Re-resolve cached players on the 1-second poll (`Loader::rewarm`) as soon as any temporary user or group node expires, instead of waiting for the next SQL refresh cycle.
- Handle SQL boolean `value` columns returned as text (`true`/`false`/`t`/`f`/`1`/`0`) or `BIT(1)` bytes in addition to integers.
- Cancel scheduled refresh, context, and poll tasks cleanly in `on_disable`, and skip redundant work in `on_join`/`refresh`/`recheck_contexts` when `[db.*]` is unconfigured.

### Improved
- Cache per-group weights within a single resolution pass and pre-filter weight nodes before deduplication to avoid redundant allocations on large group tables.
- Support `server` and underscored key aliases (`server_context`, `refresh_secs`) in `config.yml` with native unit test coverage.
- Eliminate dead-code compiler warning on `wasm32-wasip2` builds.

## [0.1.1] - 2026-11-26

### Changed
- Updated to BeichenMC v0.3.0-mc26.4 (Minecraft 26.4 GA) and switched release WASM profile to thin LTO with stripped debuginfo.
- Warn once and stay idle when `[db.*]` connection is not configured.
- Added GitHub Actions test, WASM build, and release workflow.
