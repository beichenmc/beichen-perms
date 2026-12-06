//! The `perms` guest (`perms.wasm`) end to end: a player joins, the guest reads the
//! permission SQL tables through the `db` interface, and the resolved snapshot it publishes with
//! `perms.set-player-perms` lands on the player, where `has-permission`, the command tree and the
//! gates read it.
//!
//! Two variants. The fake-connection test runs everywhere the guest is built. The MariaDB test
//! (`#[ignore]`) runs the same join through the real `mysql://` connection against a database with
//! the `luckperms_*` schema; it needs `BEICHEN_DB_E2E_URL`.
//!
//! The guest is staged from `BEICHEN_PLUGIN_WASM_DIR` (a Cargo target dir: the guest lives at
//! `<dir>/wasm32-wasip2/{release,debug}/perms.wasm`). The test skips when it is not built;
//! `BEICHEN_REQUIRE_PLUGIN_WASM=1` makes that a failure.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use beichen_net::offline_uuid;
use beichen_server::plugins::db::{DbConnection, DbValue, MysqlConnection, Row, RunFuture};
use beichen_testkit::{FakeClient, TestServer};
use mc_protocol::packets::play_clientbound_ui as up;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/profiles")
}

/// Fake SQL permission tables for one player: a `default` user with a `mod` primary group, the
/// `mod` group carrying `meetups.staff` and `weight.5`, plus a false `group.blocked`
/// user node whose target group carries `minecraft.command.gamemode`.
struct FakePermsDb {
    player: String,
    queries: AtomicUsize,
}

fn text(s: &str) -> DbValue {
    DbValue::Text(s.to_string())
}

impl DbConnection for FakePermsDb {
    fn run(&self, sql: String, params: Vec<DbValue>) -> RunFuture {
        self.queries.fetch_add(1, Ordering::SeqCst);
        let uuid_matches = params.first() == Some(&text(&self.player));
        let rows: Vec<Row> = if sql.starts_with("SELECT name FROM luckperms_groups") {
            // The groups in `luckperms_groups`; `default` is implicit.
            vec![vec![text("mod")], vec![text("blocked")]]
        } else if sql.starts_with("SELECT name, permission") {
            vec![
                vec![text("mod"), text("meetups.staff"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
                vec![text("mod"), text("weight.5"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
                vec![text("blocked"), text("minecraft.command.gamemode"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
            ]
        } else if sql.starts_with("SELECT username, primary_group") {
            if uuid_matches { vec![vec![text("LpStaff"), text("mod")]] } else { Vec::new() }
        } else if sql.starts_with("SELECT permission, value") {
            if uuid_matches {
                vec![
                    vec![text("meetups.vote"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
                    // Primary group membership as a global `group.<name>` row.
                    vec![text("group.mod"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
                    vec![text("group.blocked"), DbValue::Int(0), text("global"), text("global"), DbValue::Int(0), text("{}")],
                    // World-scoped rows (R6-79): the player joins in the overworld (`world`), so the `world` deny
                    // applies and the `world_nether` grant does not.
                    vec![text("scoped.fly"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text("{}")],
                    vec![text("scoped.fly"), DbValue::Int(0), text("global"), text("world"), DbValue::Int(0), text("{}")],
                    vec![text("scoped.nether"), DbValue::Int(1), text("global"), text("world_nether"), DbValue::Int(0), text("{}")],
                    vec![text("scoped.creative"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text(r#"{"gamemode":"creative"}"#)],
                    vec![text("scoped.dim"), DbValue::Int(1), text("global"), text("global"), DbValue::Int(0), text(r#"{"dimension-type":["normal"]}"#)],
                ]
            } else {
                Vec::new()
            }
        } else {
            return Box::pin(async { Err("unexpected statement in the fake".to_string()) });
        };
        Box::pin(async move { Ok(rows) })
    }
}

/// Boot the `test-perms` fixture with the guest staged and `conn` as the `luckperms`
/// connection. `None` when the guest is not built.
fn boot_with(conn: Arc<dyn DbConnection>) -> Option<TestServer> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let built = ["release", "debug"]
        .into_iter()
        .any(|p| beichen_testkit::plugin_wasm_dir(&root).join(p).join("perms.wasm").is_file());
    if !built {
        assert!(
            std::env::var("BEICHEN_REQUIRE_PLUGIN_WASM").is_err(),
            "the perms guest is not built and BEICHEN_REQUIRE_PLUGIN_WASM is set: \
             (cd plugins && cargo build --release -p perms --target wasm32-wasip2)"
        );
        eprintln!("skipping: perms.wasm absent");
        return None;
    }
    let mut srv = TestServer::with_profile_dir("test-perms", fixtures_dir()).expect("boot the perms fixture");
    beichen_server::plugins::install(&mut srv.server);
    srv.setup_platform();
    srv.server.db_mut().insert("luckperms", conn);
    Some(srv)
}

/// Boot with the fake permission tables for `player`.
fn boot(player: &str) -> Option<(TestServer, Arc<FakePermsDb>)> {
    let fake = Arc::new(FakePermsDb { player: offline_uuid(player).to_string(), queries: AtomicUsize::new(0) });
    let srv = boot_with(fake.clone())?;
    Some((srv, fake))
}

/// Tick until the player has a published snapshot (the queries answer on the db runtime).
fn wait_for_snapshot(srv: &mut TestServer, name: &str, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        srv.tick();
        if srv.player(name).perms.is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// The literal names directly under the command tree's root.
fn root_names(tree: &up::Commands) -> Vec<String> {
    let root = &tree.entries[tree.root_index as usize];
    root.children
        .iter()
        .map(|&c| match &tree.entries[c as usize].stub {
            up::CommandNodeStub::Literal { name } => name.clone(),
            _ => String::new(),
        })
        .collect()
}

/// R6-79: rows scoped to a world or a context apply when the player is in it and are skipped otherwise. The player
/// joins the overworld (Bukkit name `world`, dimension-type `normal`) in survival.
#[test]
fn world_and_context_scoped_rows_apply_only_where_the_player_is() {
    let name = "LpStaff";
    let Some((mut srv, _fake)) = boot(name) else { return };
    let _client = FakeClient::connect(&mut srv, name);
    assert!(wait_for_snapshot(&mut srv, name, Duration::from_secs(2)), "the guest published a snapshot");

    let perms = srv.player(name).perms.clone().expect("snapshot");
    assert_eq!(perms.has("scoped.fly"), Some(false), "the `world` deny applies and beats the global grant");
    assert_eq!(perms.has("scoped.nether"), None, "a `world_nether` grant does not apply in the overworld");
    assert_eq!(perms.has("scoped.creative"), None, "a gamemode=creative row does not apply in survival");
    assert_eq!(perms.has("scoped.dim"), Some(true), "dimension-type normal holds in the overworld");
}

#[test]
fn joining_player_gets_the_group_nodes_the_guest_resolved() {
    let name = "LpStaff";
    let Some((mut srv, fake)) = boot(name) else { return };
    let _client = FakeClient::connect(&mut srv, name);
    assert!(
        wait_for_snapshot(&mut srv, name, Duration::from_secs(2)),
        "the guest published a snapshot for the joined player"
    );

    let perms = srv.player(name).perms.clone().expect("snapshot");
    assert_eq!(perms.primary_group, "mod", "the players row's group");
    assert_eq!(perms.has("meetups.staff"), Some(true), "inherited from the mod group");
    assert_eq!(perms.has("meetups.vote"), Some(true), "the user's own row");
    assert_eq!(perms.has("meetups.host"), None, "an unlisted node stays unset");
    assert_eq!(perms.weight, 5);
    assert!(fake.queries.load(Ordering::SeqCst) >= 3, "groups, player and user queries ran");
}

#[test]
fn a_negated_group_node_does_not_grant_the_group() {
    let name = "LpStaff";
    let Some((mut srv, _fake)) = boot(name) else { return };
    let _client = FakeClient::connect(&mut srv, name);
    assert!(wait_for_snapshot(&mut srv, name, Duration::from_secs(2)), "the guest published a snapshot");

    let perms = srv.player(name).perms.clone().expect("snapshot");
    assert_eq!(perms.has("group.blocked"), Some(false), "the negated inheritance node is still published");
    assert_eq!(
        perms.has("minecraft.command.gamemode"),
        None,
        "a false group.blocked node must not inherit the blocked group's command grant",
    );
}

/// The same join through a real MariaDB with the `luckperms_*` SQL schema. The database must hold
/// the player `LpE2E` (offline UUID) in group `admin` (a `luckperms_user_permissions` row `group.admin`),
/// with `uhc.admin`, `weight.10` and `minecraft.command.gamemode` in that group.
#[test]
#[ignore = "needs BEICHEN_DB_E2E_URL: a MariaDB with luckperms_* schema and the LpE2E seed"]
fn joining_player_in_admin_group_gets_its_nodes_from_mariadb() {
    let name = "LpE2E";
    let url = std::env::var("BEICHEN_DB_E2E_URL").expect("BEICHEN_DB_E2E_URL");
    let conn = Arc::new(MysqlConnection::new(&url).expect("a mysql:// URL"));
    let Some(mut srv) = boot_with(conn) else { return };
    let mut client = FakeClient::connect(&mut srv, name);
    assert!(
        wait_for_snapshot(&mut srv, name, Duration::from_secs(15)),
        "the guest published a snapshot from MariaDB for the joined player"
    );

    let perms = srv.player(name).perms.clone().expect("snapshot");
    assert_eq!(perms.primary_group, "admin", "luckperms_players.primary_group");
    assert_eq!(perms.has("uhc.admin"), Some(true), "has-permission: the admin group's node");
    assert_eq!(perms.weight, 10, "weight.10 from the admin group");

    // The snapshot change resends the permission level and the command tree.
    let eid = client.eid;
    client.sync(&mut srv, 2);
    let tree = client.commands.clone().expect("the command tree after the snapshot");
    assert!(root_names(&tree).iter().any(|n| n == "gamemode"), "the command tree shows /gamemode");
    let before = srv.player(name).gamemode;
    let out = srv.server.run_command(Some(eid), name, "gamemode creative", 0);
    assert!(!out.contains("Unknown"), "{out}");
    assert_ne!(srv.player(name).gamemode, before, "the granted node lets the admin switch gamemode");
}

#[test]
fn a_join_with_no_player_row_resolves_to_the_default_group() {
    let name = "LpNobody";
    let Some((mut srv, _fake)) = boot("LpStaff") else { return };
    let _client = FakeClient::connect(&mut srv, name);
    // The fake answers no player row for this UUID: the default group applies, no `mod` nodes.
    assert!(wait_for_snapshot(&mut srv, name, Duration::from_secs(2)), "a snapshot is published");
    let perms = srv.player(name).perms.clone().expect("snapshot");
    assert_eq!(perms.primary_group, "default");
    assert_eq!(perms.has("meetups.staff"), None, "the mod group does not apply");
}
