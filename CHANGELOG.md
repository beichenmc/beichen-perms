# Changelog

All notable changes to `beichen-perms` are documented in this file.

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
