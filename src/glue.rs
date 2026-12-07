//! The WIT side of `perms`: the host calls the pure loader and resolver need.
//!
//! The lock (`STATE`) is never held across a host call. `db.query` and
//! `perms.set-player-perms` do not re-enter the guest, but the lock is not reentrant, so
//! the rule keeps it short and makes the call order obvious.

use std::collections::HashMap;

use parking_lot::Mutex;

use crate::bindings;
use crate::bindings::Guest;
use crate::bindings::beichenmc::plugin::commands::CommandSender;
use crate::bindings::beichenmc::plugin::events::{self, Event, EventKind};
use crate::bindings::beichenmc::plugin::types::Priority;
use crate::bindings::beichenmc::plugin::{clock, db, log, perms, player, scheduler, server, storage, world};
use crate::load::{Cell, Loader, Publish, Work, parse_group_names, parse_groups, parse_player, parse_user, undashed, uuid_forms};
use crate::resolve::{PrimaryCalc, Resolved, dimension_kind};

/// The config file in the plugin's data directory (`plugins/perms/`).
const CONFIG_FILE: &str = "config.yml";
const TICKS_PER_SECOND: u32 = 20;
/// How often a player's world and game mode are compared with the ones their nodes were resolved in.
const CONTEXT_POLL_TICKS: u32 = TICKS_PER_SECOND;
const DEFAULT_REFRESH_SECS: u32 = 30;
/// Group table (`luckperms_groups`); `default` always counts.
const GROUP_NAMES_SQL: &str = "SELECT name FROM luckperms_groups";
/// `ORDER BY id`: rows arrive in insertion order, so of two rows with identical key/contexts/expiry-flag
/// the later one (highest id) wins.
const GROUPS_SQL: &str =
    "SELECT name, permission, value, server, world, expiry, contexts FROM luckperms_group_permissions ORDER BY id";
const PLAYER_SQL: &str = "SELECT username, primary_group FROM luckperms_players WHERE uuid = ? OR uuid = ?";
const USER_SQL: &str =
    "SELECT permission, value, server, world, expiry, contexts FROM luckperms_user_permissions WHERE uuid = ? OR uuid = ? ORDER BY id";

struct Config {
    server_context: String,
    refresh_secs: u32,
    /// `primary-group-calculation`: `parents-by-weight` by default unless configured otherwise.
    primary_calc: PrimaryCalc,
}

struct State {
    loader: Loader,
    /// The query each request id answers, until its result is taken.
    in_flight: HashMap<u64, Work>,
    /// The `run-task-timer` that starts a refresh cycle.
    refresh_task: u32,
    /// The `run-task-timer` that notices a player's world or game mode changing.
    context_task: u32,
    /// The one-tick poll that submits and takes queries; `Some` while one is scheduled.
    poll_task: Option<u32>,
    /// Set once the host refuses queries because `[db.<name>]` is not configured in `server.toml`.
    /// Prevents per-join/per-tick log spam and cancels background timers cleanly until reload.
    db_unconfigured: bool,
}

impl State {
    fn new(server_context: &str) -> Self {
        Self {
            loader: Loader::new(server_context),
            in_flight: HashMap::new(),
            refresh_task: 0,
            context_task: 0,
            poll_task: None,
            db_unconfigured: false,
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock();
    f(guard.get_or_insert_with(|| State::new("global")))
}

fn read_config() -> Config {
    let mut config = Config {
        server_context: "global".to_string(),
        refresh_secs: DEFAULT_REFRESH_SECS,
        primary_calc: PrimaryCalc::default(),
    };
    let Some(text) = storage::read_config(CONFIG_FILE) else {
        return config;
    };
    match serde_yaml::from_str::<serde_yaml::Value>(&text) {
        Ok(value) => {
            if let Some(context) = value.get("server-context").and_then(|v| v.as_str()) {
                config.server_context = context.to_string();
            }
            if let Some(secs) = value.get("refresh-secs").and_then(|v| v.as_u64()) {
                config.refresh_secs = secs.clamp(1, 3600) as u32;
            }
            // Standard key name; `primary_group_calculation` is accepted too.
            let calc = value.get("primary-group-calculation").or_else(|| value.get("primary_group_calculation"));
            if let Some(calc) = calc.and_then(|v| v.as_str()) {
                config.primary_calc = PrimaryCalc::parse(calc);
            }
        }
        Err(e) => log::log(
            log::Level::Warn,
            &format!("perms: {CONFIG_FILE} unreadable ({e}), using the defaults"),
        ),
    }
    config
}

/// `PlayerJoin`: start resolving the player (a non-UUID id cannot be a SQL user key).
fn on_join(player_id: &str) {
    let Some(uuid) = uuid_forms(player_id) else {
        log::log(
            log::Level::Warn,
            &format!("perms: join id {player_id:?} is not a UUID; the player is not resolved"),
        );
        return;
    };
    with_state(|s| s.loader.request(&uuid));
    pump();
}

/// `PlayerQuit`: the host drops the snapshot with the player; the guest forgets its bookkeeping.
fn on_quit(player_id: &str) {
    if let Some(uuid) = uuid_forms(player_id) {
        with_state(|s| s.loader.forget(&uuid));
    }
}

/// The refresh cycle: reload the group table and re-resolve every online player.
fn refresh() {
    let online: Vec<String> = player::online_players()
        .iter()
        .filter_map(|p| uuid_forms(&p.player))
        .collect();
    with_state(|s| s.loader.refresh(&online));
    pump();
}

/// Submit the owed queries, take the finished ones, publish the changed resolutions, and keep
/// one poll tick scheduled while work is still pending.
fn pump() {
    if with_state(|s| s.db_unconfigured) {
        return;
    }
    let owed = with_state(|s| s.loader.owed());
    for (i, work) in owed.iter().enumerate() {
        let (sql, params) = statement(work);
        match db::query(&sql, &params) {
            Ok(id) => with_state(|s| {
                s.in_flight.insert(id, work.clone());
            }),
            // The host's in-flight bound: this work and the rest of the batch wait for the next poll.
            Err(e) if e.contains("in flight") => {
                with_state(|s| {
                    for waiting in &owed[i..] {
                        s.loader.requeue(waiting);
                    }
                });
                break;
            }
            Err(e) if e.contains("not configured") => {
                let (refresh_id, context_id, already_warned) = with_state(|s| {
                    let was = s.db_unconfigured;
                    s.db_unconfigured = true;
                    for remaining in &owed[i..] {
                        s.loader.failed(remaining);
                    }
                    (s.refresh_task, s.context_task, was)
                });
                if !already_warned {
                    if refresh_id != 0 {
                        scheduler::cancel_task(refresh_id);
                    }
                    if context_id != 0 {
                        scheduler::cancel_task(context_id);
                    }
                    log::log(
                        log::Level::Warn,
                        &format!("perms: {e}; staying idle until [db.*] is configured and plugin is reloaded"),
                    );
                }
                return;
            }
            Err(e) => {
                log::log(log::Level::Warn, &format!("perms: {} refused: {e}", describe(work)));
                with_state(|s| s.loader.failed(work));
            }
        }
    }

    for result in db::take_results() {
        let Some(work) = with_state(|s| s.in_flight.remove(&result.request_id)) else {
            continue;
        };
        match result.outcome {
            db::DbOutcome::Rows(rows) => {
                let rows = cells(rows);
                with_state(|s| apply(&mut s.loader, &work, &rows));
            }
            db::DbOutcome::Error(e) => {
                log::log(log::Level::Warn, &format!("perms: {} failed: {e}", describe(&work)));
                with_state(|s| s.loader.failed(&work));
            }
        }
    }

    for note in with_state(|s| s.loader.take_notes()) {
        log::log(log::Level::Error, &format!("perms: {note}"));
    }

    if with_state(|s| s.loader.has_finishable()) {
        sync_contexts();
    }
    let now = clock::now_millis() / 1000;
    for publish in with_state(|s| s.loader.finish(now)) {
        publish_snapshot(publish);
    }

    let busy = with_state(|s| s.loader.busy() || !s.in_flight.is_empty());
    if busy && with_state(|s| s.poll_task.is_none()) {
        let task = scheduler::run_task_later(1);
        with_state(|s| s.poll_task = Some(task));
    }
}

/// Every online player's `(uuid, world, dimension-type, gamemode)`, for the world- and context-scoped
/// nodes. The world is the level name (`world`, `world_nether`).
fn sync_contexts() {
    let worlds = world::list_worlds();
    let players = server::online_players()
        .into_iter()
        .filter_map(|p| {
            let uuid = uuid_forms(&p.uuid)?;
            let level = worlds.iter().find(|w| w.id == p.world);
            let name = level.map(|w| w.name.clone()).unwrap_or_default();
            let kind = level.map(|w| dimension_kind(&w.dimension_type).to_string()).unwrap_or_default();
            Some((uuid, name, kind, p.game_mode))
        })
        .collect();
    with_state(|s| s.loader.set_contexts(players));
}

/// The once-a-second check: a player that changed world or game mode is re-resolved from the loaded rows.
fn recheck_contexts() {
    sync_contexts();
    let now = clock::now_millis() / 1000;
    for publish in with_state(|s| s.loader.rewarm(now)) {
        publish_snapshot(publish);
    }
}

fn statement(work: &Work) -> (String, Vec<db::DbValue>) {
    match work {
        Work::Groups => (GROUPS_SQL.to_string(), Vec::new()),
        Work::GroupNames => (GROUP_NAMES_SQL.to_string(), Vec::new()),
        Work::Player(uuid) => (PLAYER_SQL.to_string(), uuid_params(uuid)),
        Work::User(uuid) => (USER_SQL.to_string(), uuid_params(uuid)),
    }
}

/// The dashed and the undashed spelling: `luckperms_*` rows store either.
fn uuid_params(dashed: &str) -> Vec<db::DbValue> {
    vec![
        db::DbValue::Text(dashed.to_string()),
        db::DbValue::Text(undashed(dashed)),
    ]
}

fn describe(work: &Work) -> &'static str {
    match work {
        Work::Groups => "group table query",
        Work::GroupNames => "group list query",
        Work::Player(_) => "player query",
        Work::User(_) => "permission query",
    }
}

fn cells(rows: Vec<Vec<db::DbValue>>) -> Vec<Vec<Cell>> {
    rows.into_iter()
        .map(|row| {
            row.into_iter()
                .map(|value| match value {
                    db::DbValue::Null => Cell::Null,
                    db::DbValue::Int(i) => Cell::Int(i),
                    db::DbValue::Real(f) => Cell::Real(f),
                    db::DbValue::Text(s) => Cell::Text(s),
                    db::DbValue::Bytes(b) => Cell::Bytes(b),
                })
                .collect()
        })
        .collect()
}

fn apply(loader: &mut Loader, work: &Work, rows: &[Vec<Cell>]) {
    match work {
        Work::Groups => loader.got_groups(parse_groups(rows)),
        Work::GroupNames => loader.got_group_names(parse_group_names(rows)),
        Work::Player(uuid) => loader.got_player(uuid, parse_player(rows)),
        Work::User(uuid) => loader.got_user(uuid, parse_user(rows)),
    }
}

fn publish_snapshot(publish: Publish) {
    let Publish { uuid, resolved } = publish;
    let Resolved {
        nodes,
        primary_group,
        prefix,
        suffix,
        weight,
    } = resolved;
    let snapshot = perms::PermSnapshot {
        nodes: nodes
            .into_iter()
            .map(|(permission, value)| perms::PermNode { permission, value })
            .collect(),
        primary_group,
        prefix,
        suffix,
        weight,
    };
    if !perms::set_player_perms(&uuid, Some(&snapshot)) {
        log::log(
            log::Level::Warn,
            &format!("perms: snapshot for {uuid} refused (offline, or the bounds were exceeded)"),
        );
    }
}

/// The scheduler task callbacks: the refresh cycle and the poll.
fn handle_task(task: u32) {
    if with_state(|s| s.refresh_task) == task {
        refresh();
    }
    if with_state(|s| s.context_task) == task {
        recheck_contexts();
    }
    if with_state(|s| s.poll_task) == Some(task) {
        with_state(|s| s.poll_task = None);
        pump();
    }
}

struct Component;

impl Guest for Component {
    fn on_enable() {
        events::register(EventKind::PlayerJoin, Priority::Normal, false);
        events::register(EventKind::PlayerQuit, Priority::Normal, false);
        let config = read_config();
        let period = config.refresh_secs * TICKS_PER_SECOND;
        let refresh_task = scheduler::run_task_timer(period, period);
        let context_task = scheduler::run_task_timer(CONTEXT_POLL_TICKS, CONTEXT_POLL_TICKS);
        *STATE.lock() = Some(State {
            refresh_task,
            context_task,
            loader: Loader::new(&config.server_context).with_primary_calc(config.primary_calc),
            ..State::new(&config.server_context)
        });
        // Players already online (a reload) resolve on the first poll.
        for p in player::online_players() {
            if let Some(uuid) = uuid_forms(&p.player) {
                with_state(|s| s.loader.request(&uuid));
            }
        }
        let task = scheduler::run_task_later(1);
        with_state(|s| s.poll_task = Some(task));
    }

    fn on_disable() {
        *STATE.lock() = None;
    }

    fn on_event(_handler: u32, event: Event) -> Event {
        match event {
            Event::PlayerJoin(e) => {
                on_join(&e.player);
                Event::PlayerJoin(e)
            }
            Event::PlayerQuit(e) => {
                on_quit(&e.player);
                Event::PlayerQuit(e)
            }
            other => other,
        }
    }

    fn on_command(_sender: CommandSender, _label: String, _args: Vec<String>) -> bool {
        false
    }

    fn on_tab_complete(_sender: CommandSender, _label: String, _args: Vec<String>) -> Vec<String> {
        Vec::new()
    }

    fn on_task(task: u32) {
        handle_task(task);
    }
}

bindings::export!(Component with_types_in bindings);
