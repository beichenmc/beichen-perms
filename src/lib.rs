//! perms: SQL permission resolver guest for BeichenMC.
//!
//! - `resolve.rs`: permission calculation (inheritance, expiry, contexts, prefix/suffix/weight).
//! - `load.rs`: which queries a join or a refresh owes, what came back, and which
//!   resolutions changed. Pure, so `cargo test -p perms` runs natively.
//! - `glue.rs` (wasm only): the WIT calls. Queries go through `db.query` and run off the tick
//!   thread; `db.take-results` is polled on a one-tick task while work is pending; changed
//!   snapshots go out with `perms.set-player-perms`.
//!
//! Config: `plugins/perms/config.yml`, keys `server-context` (default `global`; a node row
//! applies when its `server` column is `global` or this string), `refresh-secs` (default 30) and
//! `primary-group-calculation` (`stored`, `parents-by-weight` or `all-parents-by-weight`; default
//! `parents-by-weight`).

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

mod admin;
mod load;
mod resolve;

#[cfg(target_arch = "wasm32")]
mod bindings;

#[cfg(target_arch = "wasm32")]
mod db_write_bindings;

#[cfg(target_arch = "wasm32")]
mod glue;
