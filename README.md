# beichen-perms

Independent Rust/WASM permissions resolver plugin for BeichenMC with LuckPerms-compatible SQL schema, context matching, and inheritance resolution. Also provides the `/lp` administration commands (`lp`, `luckperms`, `perm`, `perms`, `permission`, `permissions`): user/group inspection, permission checks, trees, timed grants and removals with contexts, parents, meta/prefix/suffix overrides (with quoted spaces, color codes, MiniMessage tags, and Unicode emoticons), group creation/deletion, sync and verbose — permission-controlled (`perms.inspect`, `perms.admin`, `perms.verbose`) with context-aware tab completion.

Administration writes never run through the read connection: they call operator-named prepared statements on the separate `[db.luckperms-write]` connection via the `db-write` host import (`write_plugin` must match the deployed `.wasm` filename stem — `"perms"` for the default `perms.wasm`, or `"luckperms"` if staged/renamed as `luckperms.wasm`). The guest cannot register statements or choose SQL. See `db-write-statements.example.toml` for the canonical statements and parameter order. Without that separate authority every write fails closed and reads are unaffected. Successful writes trigger a fresh-generation refresh of the affected online holder (evicting offline LRU cache entries without polluting online state) or everyone for group changes, so snapshots — and command visibility — propagate without reconnecting and pre-write reads still in flight can never publish stale state.

Permission `set` is a replace, not an append: the named statements are `CALL`s to the reviewed `SECURITY INVOKER` procedures in `sql/write-procedures.sql` (install once as DBA in the luckperms database), which serialize per holder with `GET_LOCK` and DELETE+INSERT the exact natural key in one transaction — the permission tables have no unique key on that natural key, so a plain `INSERT` could never replace an existing grant/deny. `parent set` replaces all of a user's `group.*` nodes with one global permanent parent and stores it as `primary_group` in the same transaction; `group delete` refuses while the group is in use (primary group or inherited anywhere) and otherwise removes the group together with its own rows. A server-side refusal is reported as definitively not applied; a timeout/interruption is reported as uncertain (it may have committed) and the holder is re-read instead of claiming nothing changed. Every effective write also increments the single-row `beichen_permission_revision(id=1, revision)` counter inside the same transaction (watermark contract in `sql/write-procedures.sql`); verify the semantics against a disposable MariaDB with `sql/test-write-procedures.sql`.

Target runtime: **BeichenMC `v0.4.1-mc26.4`** (`beichenmc:plugin` WIT / `wasm32-wasip2`, plus optional `beichenmc:db-write@0.1.0` for database administration writes).

## Build

```bash
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2
```

Output component: `target/wasm32-wasip2/release/perms.wasm`

### Host unit tests

```bash
cargo test --target x86_64-unknown-linux-gnu
```

## Interoperability Notice

This is an independent Rust implementation built for BeichenMC. No upstream source code is copied or bundled. Not affiliated with or endorsed by LuckPerms or its authors.

## License

MIT License (see `LICENSE`).
