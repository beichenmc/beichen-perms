//! The WIT side of `perms`: the host calls the pure loader and resolver need.
//!
//! The lock (`STATE`) is never held across a host call. `db.query` and
//! `perms.set-player-perms` do not re-enter the guest, but the lock is not reentrant, so
//! the rule keeps it short and makes the call order obvious.

use std::collections::HashMap;

use parking_lot::Mutex;

use crate::admin::{
    Action, CompleteCtx, Holder, LpCaps, WriteOutcome, WritePlan, build_write, check_verdict,
    classify_write_error, complete as complete_lp, group_info_lines, group_tree_lines, help_lines,
    meta_info_lines, parse as parse_lp, user_info_lines, user_tree_lines,
};
use crate::bindings;
use crate::bindings::Guest;
use crate::bindings::beichenmc::plugin::commands::{CommandSender, SenderKind};
use crate::bindings::beichenmc::plugin::events::{self, Event, EventKind};
use crate::bindings::beichenmc::plugin::types::{ChatTarget, GameMode, Priority};
use crate::db_write_bindings::beichenmc::db_write::db_write as db_write;
use crate::bindings::beichenmc::plugin::{clock, db, log, perms, player, scheduler, server, storage, world};
use crate::load::{
    Cell, Config, Loader, Publish, Work, parse_group_names, parse_groups, parse_player, parse_user, undashed,
    uuid_forms,
};
use crate::resolve::{Resolved, dimension_kind, normalize_group};

/// The config file in the plugin's data directory (`plugins/perms/`).
const CONFIG_FILE: &str = "config.yml";
const TICKS_PER_SECOND: u32 = 20;
/// Group table (`luckperms_groups`); `default` always counts.
const GROUP_NAMES_SQL: &str = "SELECT name FROM luckperms_groups";
/// `ORDER BY id`: rows arrive in insertion order, so of two rows with identical key/contexts/expiry-flag
/// the later one (highest id) wins.
const GROUPS_SQL: &str =
    "SELECT name, permission, value, server, world, expiry, contexts FROM luckperms_group_permissions ORDER BY id";
const PLAYER_SQL: &str = "SELECT username, primary_group FROM luckperms_players WHERE uuid = ? OR uuid = ?";
const USER_SQL: &str =
    "SELECT permission, value, server, world, expiry, contexts FROM luckperms_user_permissions WHERE uuid = ? OR uuid = ? ORDER BY id";

struct State {
    loader: Loader,
    /// The query each request id answers, until its result is taken.
    in_flight: HashMap<u64, Work>,
    /// Cached `world_id -> (world_name, dimension_kind)` updated on enable and `WorldLoad`.
    worlds: HashMap<String, (String, String)>,
    /// The `run-task-timer` that starts a refresh cycle.
    refresh_task: u32,
    /// The one-tick poll that submits and takes queries; `Some` while one is scheduled.
    poll_task: Option<u32>,
    /// One-shot timer armed only when a cached player has an upcoming temporary-node expiry.
    expiry_task: Option<(u32, i64)>,
    /// Set once the host refuses queries because `[db.<name>]` is not configured in `server.toml`.
    /// Prevents per-join/per-tick log spam and cancels background timers cleanly until reload.
    db_unconfigured: bool,
    /// `/lp verbose` session toggle: check verdicts are logged while on.
    verbose: bool,
    /// Write requests awaiting their `db.take-results` outcome, by shared request id.
    pending_writes: HashMap<u64, PendingWrite>,
}

/// One in-flight `/lp` write and where its outcome is reported.
struct PendingWrite {
    plan: WritePlan,
    reply_to: ReplyTarget,
}

#[derive(Clone)]
enum ReplyTarget {
    Console,
    Player(String),
}

impl ReplyTarget {
    fn chat_target(&self) -> ChatTarget {
        match self {
            ReplyTarget::Console => ChatTarget::Console,
            ReplyTarget::Player(id) => ChatTarget::Player(id.clone()),
        }
    }
}

impl State {
    fn new(server_context: &str) -> Self {
        Self {
            loader: Loader::new(server_context),
            in_flight: HashMap::new(),
            worlds: HashMap::new(),
            refresh_task: 0,
            poll_task: None,
            expiry_task: None,
            db_unconfigured: false,
            verbose: false,
            pending_writes: HashMap::new(),
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock();
    f(guard.get_or_insert_with(|| State::new("global")))
}

fn read_config() -> Config {
    let Some(text) = storage::read_config(CONFIG_FILE) else {
        return Config::default();
    };
    match Config::parse(&text) {
        Ok(config) => config,
        Err(e) => {
            log::log(
                log::Level::Warn,
                &format!("perms: {CONFIG_FILE} unreadable ({e}), using the defaults"),
            );
            Config::default()
        }
    }
}

/// `PlayerJoin`: eagerly publish any cached snapshot on tick 0 (eliminating the async join
/// permission race on reconnects), then start the async SQL refresh in the background.
fn on_join(player_id: &str) {
    if with_state(|s| s.db_unconfigured) {
        return;
    }
    let Some(uuid) = uuid_forms(player_id) else {
        log::log(
            log::Level::Warn,
            &format!("perms: join id {player_id:?} is not a UUID; the player is not resolved"),
        );
        return;
    };
    if let Some(info) = server::get_player_info(player_id) {
        let (name, kind) = lookup_world_meta(&info.world);
        with_state(|s| s.loader.set_player_context(&uuid, name, kind, info.game_mode));
    }
    let now = clock::now_millis() / 1000;
    if let Some(publish) = with_state(|s| s.loader.eager_publish_cached(&uuid, now)) {
        publish_snapshot(publish);
        sync_expiry_timer(now);
    }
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
    if with_state(|s| s.db_unconfigured) {
        return;
    }
    let online: Vec<String> = player::online_players()
        .iter()
        .filter_map(|p| uuid_forms(&p.player))
        .collect();
    with_state(|s| s.loader.refresh(&online));
    pump();
}

/// Re-read the affected holder after a write (confirmed, or possibly applied):
/// a fresh-generation job supersedes any pre-write read still in flight, so a
/// stale answer can never publish over the new state. Offline user targets are
/// never loaded into the online cache/published map — their retained offline
/// LRU entry is evicted so their next join fetches fresh rows from the DB.
fn refresh_after_write(plan: &WritePlan) {
    let online: Vec<String> = player::online_players()
        .iter()
        .filter_map(|p| uuid_forms(&p.player))
        .collect();
    match &plan.refresh_user {
        Some(uuid) => {
            let is_online = online.iter().any(|u| u == uuid);
            with_state(|s| s.loader.refresh_user(uuid, is_online));
        }
        None => {
            with_state(|s| s.loader.refresh(&online));
        }
    }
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
                let (refresh_id, expiry_id, already_warned) = with_state(|s| {
                    let was = s.db_unconfigured;
                    s.db_unconfigured = true;
                    for remaining in &owed[i..] {
                        s.loader.failed(remaining);
                    }
                    (s.refresh_task, s.expiry_task.take(), was)
                });
                if !already_warned {
                    if refresh_id != 0 {
                        scheduler::cancel_task(refresh_id);
                    }
                    if let Some((exp_id, _)) = expiry_id {
                        scheduler::cancel_task(exp_id);
                    }
                    events::set_listening(EventKind::PlayerJoin, false);
                    events::set_listening(EventKind::PlayerQuit, false);
                    events::set_listening(EventKind::DimensionChange, false);
                    events::set_listening(EventKind::GameModeChange, false);
                    events::set_listening(EventKind::WorldLoad, false);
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
        if let Some(write) = with_state(|s| s.pending_writes.remove(&result.request_id)) {
            match result.outcome {
                db::DbOutcome::Rows(_) => {
                    reply_lines(&write.reply_to, &[format!("Hecho: {}.", write.plan.description)]);
                    if with_state(|s| s.verbose) {
                        log::log(
                            log::Level::Info,
                            &format!("perms verbose write ok: {} ({})", write.plan.description, write.plan.statement),
                        );
                    }
                    refresh_after_write(&write.plan);
                }
                db::DbOutcome::Error(e) => {
                    log::log(log::Level::Warn, &format!("perms: write `{}` failed: {e}", write.plan.statement));
                    match classify_write_error(&e) {
                        WriteOutcome::NotApplied => {
                            // The server replied (e.g. a procedure SIGNAL refusal,
                            // rolled back in its transaction): nothing committed.
                            reply_lines(
                                &write.reply_to,
                                &[format!(
                                    "No se aplicó ningún cambio ({}): rechazo del servidor ({e}). La base de datos no quedó modificada.",
                                    write.plan.description
                                )],
                            );
                        }
                        WriteOutcome::Uncertain => {
                            // Timeout/interruption: the statement may have committed
                            // on the server. Never claim "nothing changed"; re-read
                            // the holder so snapshots follow whatever did commit.
                            if with_state(|s| s.verbose) {
                                log::log(
                                    log::Level::Info,
                                    &format!("perms verbose write uncertain: {} ({e})", write.plan.description),
                                );
                            }
                            reply_lines(
                                &write.reply_to,
                                &[format!(
                                    "Resultado incierto ({}): no llegó confirmación y el cambio PUEDE haberse aplicado. Se está verificando el estado actual; compruébalo (/lp ... info) antes de repetirlo.",
                                    write.plan.description
                                )],
                            );
                            refresh_after_write(&write.plan);
                        }
                    }
                }
            }
            continue;
        }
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
    sync_expiry_timer(now);

    let busy = with_state(|s| s.loader.busy() || !s.in_flight.is_empty() || !s.pending_writes.is_empty());
    if busy && with_state(|s| s.poll_task.is_none()) {
        let task = scheduler::run_task_later(1);
        with_state(|s| s.poll_task = Some(task));
    }
}

fn game_mode_name(mode: GameMode) -> &'static str {
    match mode {
        GameMode::Survival => "survival",
        GameMode::Creative => "creative",
        GameMode::Adventure => "adventure",
        GameMode::Spectator => "spectator",
    }
}

/// Refresh cached `world_id -> (world_name, dimension_kind)` from the host.
fn refresh_worlds() {
    let map: HashMap<String, (String, String)> = world::list_worlds()
        .into_iter()
        .map(|w| {
            let kind = dimension_kind(&w.dimension_type).to_string();
            (w.id, (w.name, kind))
        })
        .collect();
    with_state(|s| s.worlds = map);
}

fn lookup_world_meta(world_id: &str) -> (String, String) {
    if let Some(found) = with_state(|s| s.worlds.get(world_id).cloned()) {
        return found;
    }
    refresh_worlds();
    with_state(|s| s.worlds.get(world_id).cloned()).unwrap_or_default()
}

/// Every online player's `(uuid, world, dimension-type, gamemode)`, for the world- and context-scoped
/// nodes. The world is the level name (`world`, `world_nether`).
fn sync_contexts() {
    let worlds: HashMap<String, (String, String)> = world::list_worlds()
        .into_iter()
        .map(|w| {
            let kind = dimension_kind(&w.dimension_type).to_string();
            (w.id, (w.name, kind))
        })
        .collect();
    let players = server::online_players()
        .into_iter()
        .filter_map(|p| {
            let uuid = uuid_forms(&p.uuid)?;
            let (name, kind) = worlds.get(&p.world).cloned().unwrap_or_default();
            Some((uuid, name, kind, p.game_mode))
        })
        .collect();
    with_state(|s| {
        s.worlds = worlds;
        s.loader.set_contexts(players);
    });
}

/// Arm or cancel the one-shot expiry timer based on the earliest temporary-node expiry.
/// When no cached player has a temporary node, zero timers are scheduled.
fn sync_expiry_timer(now: i64) {
    let next = with_state(|s| {
        if s.db_unconfigured {
            return None;
        }
        s.loader.earliest_cached_expiry()
    });
    let prev = with_state(|s| s.expiry_task);
    match (prev, next) {
        (Some((_, armed_at)), Some(target)) if armed_at == target => {}
        (prev_opt, Some(target)) => {
            if let Some((old_id, _)) = prev_opt {
                scheduler::cancel_task(old_id);
            }
            let delta_secs = (target - now).max(1).min(3600) as u32;
            let delay_ticks = delta_secs.saturating_mul(TICKS_PER_SECOND).max(1);
            let task = scheduler::run_task_later(delay_ticks);
            with_state(|s| s.expiry_task = Some((task, target)));
        }
        (Some((old_id, _)), None) => {
            scheduler::cancel_task(old_id);
            with_state(|s| s.expiry_task = None);
        }
        (None, None) => {}
    }
}

/// Event-driven `DimensionChange` handler: re-resolves only the moved player from cached rows.
fn on_dimension_change(player_id: &str, to_world: &str) {
    if with_state(|s| s.db_unconfigured) {
        return;
    }
    let Some(uuid) = uuid_forms(player_id) else {
        return;
    };
    let (name, kind) = lookup_world_meta(to_world);
    let updated = with_state(|s| s.loader.update_player_world(&uuid, name.clone(), kind.clone()));
    if !updated {
        let Some(info) = server::get_player_info(player_id) else {
            return;
        };
        with_state(|s| s.loader.set_player_context(&uuid, name, kind, info.game_mode));
    }
    let now = clock::now_millis() / 1000;
    if let Some(publish) = with_state(|s| s.loader.rewarm_player(&uuid, now)) {
        publish_snapshot(publish);
    }
    sync_expiry_timer(now);
}

/// Event-driven `GameModeChange` handler: re-resolves only the changed player from cached rows.
fn on_gamemode_change(player_id: &str, mode: GameMode) {
    if with_state(|s| s.db_unconfigured) {
        return;
    }
    let Some(uuid) = uuid_forms(player_id) else {
        return;
    };
    let gm = game_mode_name(mode).to_string();
    let updated = with_state(|s| s.loader.update_player_gamemode(&uuid, gm.clone()));
    if !updated {
        let Some(info) = server::get_player_info(player_id) else {
            return;
        };
        let (name, kind) = lookup_world_meta(&info.world);
        with_state(|s| s.loader.set_player_context(&uuid, name, kind, gm));
    }
    let now = clock::now_millis() / 1000;
    if let Some(publish) = with_state(|s| s.loader.rewarm_player(&uuid, now)) {
        publish_snapshot(publish);
    }
    sync_expiry_timer(now);
}

const LP_LABELS: [&str; 6] = ["lp", "luckperms", "perm", "perms", "permission", "permissions"];

fn sender_id(sender: &CommandSender) -> String {
    sender.player.clone().unwrap_or_else(|| sender.name.clone())
}

fn reply_target(sender: &CommandSender) -> ReplyTarget {
    if matches!(sender.kind, SenderKind::Console) {
        ReplyTarget::Console
    } else {
        ReplyTarget::Player(sender_id(sender))
    }
}

fn reply_lines(target: &ReplyTarget, lines: &[String]) {
    let chat = target.chat_target();
    for line in lines {
        server::send_chat(&chat, &serde_json::json!({ "text": line }).to_string());
    }
}

/// The sender's three `/lp` nodes through the host API: explicit verdicts
/// (snapshot/cache) win, the manifest `op` defaults cover operators with
/// no explicit verdict — never a manual op override, which would beat an
/// explicit deny. Console holds all three.
fn lp_caps(sender: &CommandSender) -> LpCaps {
    if matches!(sender.kind, SenderKind::Console) {
        return LpCaps { admin: true, inspect: true, verbose: true };
    }
    let id = sender_id(sender);
    LpCaps {
        admin: player::has_permission(&id, "perms.admin"),
        inspect: player::has_permission(&id, "perms.inspect"),
        verbose: player::has_permission(&id, "perms.verbose"),
    }
}

fn schedule_poll() {
    if with_state(|s| s.poll_task.is_none()) {
        let task = scheduler::run_task_later(1);
        with_state(|s| s.poll_task = Some(task));
    }
}

/// `(uuid, name)` for every online player, dissolved UUIDs kept dashed.
fn online_uuid_names() -> Vec<(String, String)> {
    server::online_players()
        .into_iter()
        .map(|p| (uuid_forms(&p.uuid).unwrap_or(p.uuid), p.name))
        .collect()
}

fn resolve_lp_holder(is_user: bool, raw: &str, online: &[(String, String)]) -> Result<Holder, String> {
    if is_user {
        if let Some(uuid) = uuid_forms(raw) {
            let name = online
                .iter()
                .find(|(u, _)| u == &uuid)
                .map(|(_, n)| n.clone());
            return Ok(Holder::User { uuid, name });
        }
        if let Some((uuid, name)) = online.iter().find(|(_, n)| n.eq_ignore_ascii_case(raw)) {
            return Ok(Holder::User { uuid: uuid.clone(), name: Some(name.clone()) });
        }
        Err(format!("Jugador no encontrado: {raw}. Debe estar conectado, o usa su UUID."))
    } else {
        let name = normalize_group(raw);
        if with_state(|s| s.loader.group_exists(&name)) {
            Ok(Holder::Group { name })
        } else {
            Err(format!("Grupo no encontrado: {name}."))
        }
    }
}

/// Cached admin data for `uuid`, or `None` on a cache miss (never loaded,
/// still loading, or evicted by an offline write). Callers must report the
/// miss instead of rendering the empty defaults as a real empty result:
/// offline writes queue no fetch (see `Loader::refresh_user`), so a miss
/// right after one is expected and says nothing about the stored rows.
fn user_admin_data_if_loaded(
    uuid: &str,
) -> Option<(Vec<crate::resolve::PermNode>, Resolved, Option<crate::resolve::GroupTable>, crate::resolve::Context)> {
    with_state(|s| {
        if !s.loader.user_loaded(uuid) {
            return None;
        }
        Some((
            s.loader.user_rows(uuid).map(<[crate::resolve::PermNode]>::to_vec).unwrap_or_default(),
            s.loader.resolved_for(uuid).cloned().unwrap_or_default(),
            s.loader.groups_table(),
            s.loader.context_for(uuid),
        ))
    })
}

fn user_not_loaded_line(display: &str) -> String {
    format!(
        "Datos de {display} aún no verificados en este servidor (sin caché: jugador offline, carga en curso o caché invalidada tras una escritura offline); no se muestra un resultado vacío."
    )
}

fn check_lines(holder: &Holder, node: &str, now: i64) -> Vec<String> {
    let (verdict, kind, suffix) = match holder {
        Holder::User { uuid, .. } => {
            if !with_state(|s| s.loader.user_loaded(uuid)) {
                return vec![format!(
                    "{node} en {}: sin verificar (datos aún no cargados en este servidor; no se afirma «sin establecer»).",
                    holder.label()
                )];
            }
            let resolved = with_state(|s| s.loader.resolved_for(uuid).cloned().unwrap_or_default());
            let verdict = check_verdict(&resolved.nodes, node);
            let kind = match (verdict, resolved.get(node)) {
                (Some(_), Some(v)) if Some(v) == verdict => "exacto",
                (Some(_), _) => "comodín",
                _ => "sin establecer",
            };
            (verdict, kind, String::new())
        }
        Holder::Group { name } => {
            let (rows, ctx) = with_state(|s| {
                (
                    s.loader.group_rows(name).map(<[crate::resolve::PermNode]>::to_vec).unwrap_or_default(),
                    crate::resolve::Context::from(s.loader.context_for("").server.as_str()),
                )
            });
            let nodes = crate::resolve::resolve_group_own_nodes(&rows, &ctx, now);
            let verdict = check_verdict(&nodes, node);
            let kind = if verdict.is_some() { "en el grupo" } else { "sin establecer" };
            (verdict, kind, " (grupo, sin herencia)".to_string())
        }
    };
    if with_state(|s| s.verbose) {
        log::log(
            log::Level::Info,
            &format!("perms verbose check: {} {} = {:?} ({kind}{suffix})", holder.label(), node, verdict),
        );
    }
    let text = match verdict {
        Some(true) => "true",
        Some(false) => "false",
        None => "sin establecer",
    };
    vec![format!("{node} en {}: {text}{suffix}", holder.label())]
}

fn write_precheck(action: &Action) -> Result<(), String> {
    match action {
        Action::GroupCreate { name } => {
            if with_state(|s| s.loader.group_exists(name)) {
                Err(format!("El grupo {name} ya existe."))
            } else {
                Ok(())
            }
        }
        Action::GroupDelete { name } if name == "default" => {
            Err("El grupo default no se puede borrar.".into())
        }
        Action::ParentAdd { group, .. } | Action::ParentSet { group, .. } => {
            if with_state(|s| s.loader.group_exists(group)) {
                Ok(())
            } else {
                Err(format!("Grupo no encontrado: {group}."))
            }
        }
        _ => Ok(()),
    }
}

fn handle_lp_write(sender: &CommandSender, action: &Action) {
    let target = reply_target(sender);
    if let Err(e) = write_precheck(action) {
        reply_lines(&target, &[e]);
        return;
    }
    let Some(plan) = build_write(action) else {
        reply_lines(&target, &["Acción de escritura no reconocida.".to_string()]);
        return;
    };
    match db_write::execute(plan.statement, &plan.params) {
        Ok(id) => {
            with_state(|s| {
                s.pending_writes.insert(id, PendingWrite { plan: plan.clone(), reply_to: target.clone() });
            });
            reply_lines(&target, &[format!("Solicitud registrada: {}. Se aplicará al confirmarse.", plan.description)]);
            schedule_poll();
        }
        Err(e) => {
            // execute() refused before queueing: definitively nothing ran.
            log::log(log::Level::Warn, &format!("perms: write `{}` refused: {e}", plan.statement));
            let hint = if e.contains("in flight") {
                "Hay demasiadas consultas en curso; inténtalo de nuevo en unos segundos."
            } else {
                "La autoridad de escritura db-write no está disponible para este plugin."
            };
            reply_lines(
                &target,
                &[format!("Escritura denegada ({e}): {hint} No se ha modificado nada.")],
            );
        }
    }
}

fn handle_lp(sender: &CommandSender, args: &[String]) {
    let target = reply_target(sender);
    // Root gate first (the same gate that hides the command tree): a
    // sender with none of the three nodes is refused before parsing, so
    // no subcommand — `info`/`help` included — answers, and no holder
    // existence leaks through parse errors.
    let caps = lp_caps(sender);
    if let Some(gate) = caps.pre_parse_gate(args) {
        reply_lines(&target, &[gate.message().into()]);
        return;
    }
    let now = clock::now_millis() / 1000;
    let online = online_uuid_names();
    let mut resolver = |is_user: bool, raw: &str| resolve_lp_holder(is_user, raw, &online);
    let action = match parse_lp(args, now, &mut resolver) {
        Ok(action) => action,
        Err(e) => {
            reply_lines(&target, &[e, "Escribe /lp help para la sintaxis.".into()]);
            return;
        }
    };
    if let Some(gate) = caps.gate(&action) {
        reply_lines(&target, &[gate.message().into()]);
        return;
    }
    match &action {
        Action::Help => reply_lines(&target, &help_lines()),
        Action::Info => {
            let groups = with_state(|s| s.loader.group_names().len());
            reply_lines(
                &target,
                &[
                    format!("perms {} — resolver SQL de permisos + administración /lp.", env!("CARGO_PKG_VERSION")),
                    format!("Grupos cargados: {groups}."),
                    "Lectura: db.query (solo SELECT). Escritura: statements con nombre vía db-write (conexión separada).".into(),
                ],
            );
        }
        Action::Sync => {
            refresh();
            reply_lines(&target, &["Recarga de permisos solicitada.".into()]);
        }
        Action::Editor(holder) => {
            // Local editor substitute: no web backend and no network — render the
            // holder's current state from the loaded cache and point at the /lp
            // editing subcommands that apply changes in place.
            let mut lines = vec![
                "Editor local (sin backend web): estado actual en este servidor.".to_string(),
                "Edita sin salir del juego: permission set|unset, parent add|remove|set, /lp tree.".to_string(),
            ];
            let sender_holder = || {
                let sid = sender_id(sender);
                uuid_forms(&sid)
                    .map(|uuid| (uuid, sender.name.clone()))
                    .or_else(|| online.iter().find(|(_, n)| n.eq_ignore_ascii_case(&sender.name)).cloned())
            };
            match holder {
                Some(Holder::User { uuid, name }) => {
                    let display = name.as_deref().unwrap_or(uuid);
                    match user_admin_data_if_loaded(uuid) {
                        Some((rows, resolved, _, ctx)) => {
                            lines.extend(user_info_lines(display, uuid, &rows, &resolved, &ctx, now));
                        }
                        None => lines.push(user_not_loaded_line(display)),
                    }
                }
                Some(Holder::Group { name }) => {
                    let rows = with_state(|s| s.loader.group_rows(name).map(<[crate::resolve::PermNode]>::to_vec).unwrap_or_default());
                    lines.extend(group_info_lines(name, &rows, now));
                }
                None => match sender_holder() {
                    Some((uuid, name)) => {
                        match user_admin_data_if_loaded(&uuid) {
                            Some((rows, resolved, _, ctx)) => {
                                lines.extend(user_info_lines(&name, &uuid, &rows, &resolved, &ctx, now));
                            }
                            None => lines.push(user_not_loaded_line(&name)),
                        }
                    }
                    None => lines.push("La consola no tiene resumen propio: usa /lp editor user <jugador> o /lp editor group <grupo>.".into()),
                },
            }
            reply_lines(&target, &lines);
        }
        Action::Verbose(set) => {
            let next = with_state(|s| {
                s.verbose = set.unwrap_or(!s.verbose);
                s.verbose
            });
            let detail = if next {
                "Las comprobaciones /lp check y el resultado de las escrituras se registrarán en el log del servidor."
            } else {
                "Las comprobaciones ya no se registrarán en el log del servidor."
            };
            reply_lines(
                &target,
                &[format!("Verbose {}", if next { "activado" } else { "desactivado" }), detail.to_string()],
            );
            log::log(
                log::Level::Info,
                &format!("perms verbose {} (solicitado por {})", if next { "on" } else { "off" }, sender.name),
            );
        }
        Action::TreeSender => {
            let sid = sender_id(sender);
            let found = uuid_forms(&sid)
                .map(|uuid| (uuid, sender.name.clone()))
                .or_else(|| online.iter().find(|(_, n)| n.eq_ignore_ascii_case(&sender.name)).cloned());
            match found {
                Some((uuid, name)) => {
                    match user_admin_data_if_loaded(&uuid) {
                        Some((rows, resolved, groups, ctx)) => {
                            match groups {
                                Some(groups) => reply_lines(&target, &user_tree_lines(&name, &rows, &groups, &resolved, &ctx, now)),
                                None => reply_lines(&target, &["La tabla de grupos aún no se ha cargado.".into()]),
                            }
                        }
                        None => reply_lines(&target, &[user_not_loaded_line(&name)]),
                    }
                }
                None => reply_lines(
                    &target,
                    &["La consola no tiene árbol propio: usa /lp tree user <jugador> o /lp tree group <grupo>.".into()],
                ),
            }
        }
        Action::UserInfo(Holder::User { uuid, name }) => {
            let display = name.as_deref().unwrap_or(uuid);
            match user_admin_data_if_loaded(uuid) {
                Some((rows, resolved, _, ctx)) => {
                    reply_lines(&target, &user_info_lines(display, uuid, &rows, &resolved, &ctx, now));
                }
                None => reply_lines(&target, &[user_not_loaded_line(display)]),
            }
        }
        Action::UserTree(Holder::User { uuid, name }) => {
            let display = name.as_deref().unwrap_or(uuid);
            match user_admin_data_if_loaded(uuid) {
                Some((rows, resolved, groups, ctx)) => {
                    match groups {
                        Some(groups) => reply_lines(&target, &user_tree_lines(display, &rows, &groups, &resolved, &ctx, now)),
                        None => reply_lines(&target, &["La tabla de grupos aún no se ha cargado.".into()]),
                    }
                }
                None => reply_lines(&target, &[user_not_loaded_line(display)]),
            }
        }
        Action::GroupInfo(Holder::Group { name }) => {
            let rows = with_state(|s| s.loader.group_rows(name).map(<[crate::resolve::PermNode]>::to_vec).unwrap_or_default());
            reply_lines(&target, &group_info_lines(name, &rows, now));
        }
        Action::GroupTree(Holder::Group { name }) => {
            let groups = with_state(|s| s.loader.groups_table());
            match groups {
                Some(groups) => {
                    let rows = groups.get(name).cloned().unwrap_or_default();
                    let ctx = crate::resolve::Context::from(
                        with_state(|s| s.loader.context_for("")).server.as_str(),
                    );
                    reply_lines(&target, &group_tree_lines(name, &rows, &groups, &ctx, now));
                }
                None => reply_lines(&target, &["La tabla de grupos aún no se ha cargado.".into()]),
            }
        }
        Action::Check { holder, node } => reply_lines(&target, &check_lines(holder, node, now)),
        Action::MetaInfo(Holder::User { uuid, name }) => {
            let display = name.as_deref().unwrap_or(uuid);
            match user_admin_data_if_loaded(uuid) {
                Some((rows, resolved, _, _)) => {
                    reply_lines(
                        &target,
                        &meta_info_lines(
                            display,
                            &rows,
                            resolved.prefix.as_deref(),
                            resolved.suffix.as_deref(),
                            now,
                        ),
                    );
                }
                None => reply_lines(&target, &[user_not_loaded_line(display)]),
            }
        }
        Action::MetaInfo(Holder::Group { name }) => {
            let (rows, ctx) = with_state(|s| {
                (
                    s.loader.group_rows(name).map(<[crate::resolve::PermNode]>::to_vec).unwrap_or_default(),
                    crate::resolve::Context::from(s.loader.context_for("").server.as_str()),
                )
            });
            let (eff_prefix, eff_suffix) = crate::resolve::resolve_group_own_affixes(&rows, &ctx, now);
            reply_lines(
                &target,
                &meta_info_lines(
                    &format!("grupo {name}"),
                    &rows,
                    eff_prefix.as_deref(),
                    eff_suffix.as_deref(),
                    now,
                ),
            );
        }
        _ => handle_lp_write(sender, &action),
    }
}

fn completion_node_keys(args: &[String], online: &[(String, String)]) -> Vec<String> {
    if args.len() < 2 {
        return Vec::new();
    }
    let prior: Vec<String> = args[..args.len() - 1].iter().map(|s| s.to_ascii_lowercase()).collect();
    let raw_prior: Vec<String> = args[..args.len() - 1].to_vec();
    let keys_for_user = |raw: &str| -> Vec<String> {
        let uuid = uuid_forms(raw)
            .or_else(|| online.iter().find(|(_, n)| n.eq_ignore_ascii_case(raw)).map(|(u, _)| u.clone()));
        match uuid {
            Some(uuid) => with_state(|s| match s.loader.resolved_for(&uuid) {
                Some(resolved) => resolved.nodes.iter().map(|(k, _)| k.clone()).collect(),
                None => s.loader.user_rows(&uuid).map(|rows| rows.iter().map(|r| r.key().to_string()).collect()).unwrap_or_default(),
            }),
            None => Vec::new(),
        }
    };
    match prior.first().map(String::as_str) {
        Some("check") if prior.len() >= 2 => keys_for_user(&raw_prior[1]),
        Some("user") if prior.len() >= 2 => keys_for_user(&raw_prior[1]),
        Some("group") if prior.len() >= 2 => {
            let name = normalize_group(&raw_prior[1]);
            with_state(|s| {
                s.loader
                    .group_rows(&name)
                    .map(|rows| rows.iter().map(|r| r.key().to_string()).collect())
                    .unwrap_or_default()
            })
        }
        _ => Vec::new(),
    }
}

fn statement(work: &Work) -> (String, Vec<db::DbValue>) {
    match work {
        Work::Groups(_) => (GROUPS_SQL.to_string(), Vec::new()),
        Work::GroupNames(_) => (GROUP_NAMES_SQL.to_string(), Vec::new()),
        Work::Player(uuid, _) => (PLAYER_SQL.to_string(), uuid_params(uuid)),
        Work::User(uuid, _) => (USER_SQL.to_string(), uuid_params(uuid)),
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
        Work::Groups(_) => "group table query",
        Work::GroupNames(_) => "group list query",
        Work::Player(..) => "player query",
        Work::User(..) => "permission query",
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
        Work::Groups(generation) => loader.got_groups_gen(*generation, parse_groups(rows)),
        Work::GroupNames(generation) => loader.got_group_names_gen(*generation, parse_group_names(rows)),
        Work::Player(uuid, generation) => loader.got_player_gen(uuid, *generation, parse_player(rows)),
        Work::User(uuid, generation) => loader.got_user_gen(uuid, *generation, parse_user(rows)),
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
        let still_online = player::online_players()
            .iter()
            .any(|p| uuid_forms(&p.player).as_deref() == Some(uuid.as_str()));
        with_state(|s| s.loader.publish_refused(&uuid, still_online));
        log::log(
            log::Level::Warn,
            &format!("perms: snapshot for {uuid} refused (offline, or the bounds were exceeded)"),
        );
    }
}

/// The scheduler task callbacks: the refresh cycle, query poll, and one-shot temp-node expiry.
fn handle_task(task: u32) {
    if with_state(|s| s.refresh_task) == task {
        refresh();
    }
    if with_state(|s| s.poll_task) == Some(task) {
        with_state(|s| s.poll_task = None);
        pump();
    }
    if with_state(|s| s.expiry_task.map(|(id, _)| id)) == Some(task) {
        with_state(|s| s.expiry_task = None);
        if !with_state(|s| s.db_unconfigured) {
            let now = clock::now_millis() / 1000;
            for publish in with_state(|s| s.loader.rewarm(now)) {
                publish_snapshot(publish);
            }
            sync_expiry_timer(now);
        }
    }
}

struct Component;

impl Guest for Component {
    fn on_enable() {
        events::register(EventKind::PlayerJoin, Priority::Lowest, false);
        events::register(EventKind::PlayerQuit, Priority::Normal, false);
        events::register(EventKind::DimensionChange, Priority::Monitor, false);
        events::register(EventKind::GameModeChange, Priority::Monitor, false);
        events::register(EventKind::WorldLoad, Priority::Monitor, false);
        let config = read_config();
        let period = config.refresh_secs * TICKS_PER_SECOND;
        let refresh_task = scheduler::run_task_timer(period, period);
        *STATE.lock() = Some(State {
            refresh_task,
            loader: Loader::new(&config.server_context).with_primary_calc(config.primary_calc),
            ..State::new(&config.server_context)
        });
        refresh_worlds();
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
        let tasks = STATE.lock().take().map(|s| (s.refresh_task, s.poll_task, s.expiry_task));
        if let Some((refresh_id, poll_id, expiry_id)) = tasks {
            if refresh_id != 0 {
                scheduler::cancel_task(refresh_id);
            }
            if let Some(poll_id) = poll_id {
                scheduler::cancel_task(poll_id);
            }
            if let Some((exp_id, _)) = expiry_id {
                scheduler::cancel_task(exp_id);
            }
        }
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
            Event::DimensionChange(e) => {
                on_dimension_change(&e.player, &e.to);
                Event::DimensionChange(e)
            }
            Event::GameModeChange(e) => {
                on_gamemode_change(&e.player, e.mode);
                Event::GameModeChange(e)
            }
            Event::WorldLoad(e) => {
                refresh_worlds();
                Event::WorldLoad(e)
            }
            other => other,
        }
    }

    fn on_command(sender: CommandSender, label: String, args: Vec<String>) -> bool {
        if !LP_LABELS.contains(&label.to_ascii_lowercase().as_str()) {
            return false;
        }
        handle_lp(&sender, &args);
        true
    }

    fn on_tab_complete(sender: CommandSender, label: String, args: Vec<String>) -> Vec<String> {
        if !LP_LABELS.contains(&label.to_ascii_lowercase().as_str()) {
            return Vec::new();
        }
        let caps = lp_caps(&sender);
        let can_inspect = caps.can_inspect();
        let can_verbose = caps.can_verbose();
        let can_admin = caps.admin;
        let needs_targets = can_inspect && args.len() > 1;
        let online = if needs_targets { online_uuid_names() } else { Vec::new() };
        let ctx = CompleteCtx {
            can_inspect,
            can_admin,
            can_verbose,
            online_names: online.iter().map(|(_, n)| n.clone()).collect(),
            group_names: if needs_targets { with_state(|s| s.loader.group_names()) } else { Vec::new() },
            node_keys: if needs_targets { completion_node_keys(&args, &online) } else { Vec::new() },
        };
        complete_lp(&args, &ctx)
    }

    fn on_task(task: u32) {
        handle_task(task);
    }
}

bindings::export!(Component with_types_in bindings);
