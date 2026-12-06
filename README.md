# beichen-perms

Independent Rust/WASM permissions resolver plugin for BeichenMC with LuckPerms-compatible SQL schema, context matching, and inheritance resolution.

Target runtime: **BeichenMC `v0.2.0-mc26.3`** (`beichenmc:plugin` WIT / `wasm32-wasip2`).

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
