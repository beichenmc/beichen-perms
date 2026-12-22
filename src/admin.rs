//! `/lp` administration: pure parsing, inspection rendering and write planning.
//!
//! Everything here is host-call free so it unit-tests natively. The glue
//! resolves targets, checks the sender's permission nodes, executes the
//! planned write through the operator-named `db-write` statements (never
//! guest-chosen SQL) and renders the lines. Writes are single prepared
//! statements by name; see `db-write-statements.example.toml` for the
//! canonical operator configuration and parameter order.

use std::collections::{BTreeMap, BTreeSet};

use crate::resolve::{Context, GroupTable, PermNode, Resolved, escape_meta, normalize_group};

/// Canonical named write statements (guest sends the name + string params only).
pub const STMT_USER_PERMISSION_SET: &str = "user_permission_set";
pub const STMT_USER_PERMISSION_UNSET: &str = "user_permission_unset";
pub const STMT_GROUP_PERMISSION_SET: &str = "group_permission_set";
pub const STMT_GROUP_PERMISSION_UNSET: &str = "group_permission_unset";
pub const STMT_GROUP_CREATE: &str = "group_create";
pub const STMT_GROUP_DELETE: &str = "group_delete";
pub const STMT_USER_PARENT_SET: &str = "user_parent_set";
pub const STMT_USER_META_SET: &str = "user_meta_set";
pub const STMT_USER_META_CLEAR: &str = "user_meta_clear";
pub const STMT_GROUP_META_SET: &str = "group_meta_set";
pub const STMT_GROUP_META_CLEAR: &str = "group_meta_clear";

/// (name, canonical example SQL, parameter order) — the operator copies these
/// into `[db.luckperms-write.statements]` in server.toml; the guest cannot
/// register or alter them.
#[cfg(test)]
pub const WRITE_STATEMENTS: &[(&str, &str, &str)] = &[
    (
        STMT_USER_PERMISSION_SET,
        "CALL beichen_perms_set_user_permission(?, ?, ?, ?, ?, ?, ?)",
        "uuid, permission, value (1/0), server, world, expiry (unix secs, 0=permanent), contexts JSON",
    ),
    (
        STMT_USER_PERMISSION_UNSET,
        "CALL beichen_perms_unset_user_permission(?, ?, ?, ?, ?)",
        "uuid, permission, server, world, contexts JSON",
    ),
    (
        STMT_GROUP_PERMISSION_SET,
        "CALL beichen_perms_set_group_permission(?, ?, ?, ?, ?, ?, ?)",
        "group, permission, value (1/0), server, world, expiry (unix secs, 0=permanent), contexts JSON",
    ),
    (
        STMT_GROUP_PERMISSION_UNSET,
        "CALL beichen_perms_unset_group_permission(?, ?, ?, ?, ?)",
        "group, permission, server, world, contexts JSON",
    ),
    (
        STMT_GROUP_CREATE,
        "CALL beichen_perms_create_group(?)",
        "group",
    ),
    (
        STMT_GROUP_DELETE,
        "CALL beichen_perms_delete_group(?)",
        "group",
    ),
    (
        STMT_USER_PARENT_SET,
        "CALL beichen_perms_set_user_parent(?, ?, ?)",
        "uuid, username (empty if offline/unknown), group",
    ),
    (
        STMT_USER_META_SET,
        "CALL beichen_perms_set_user_meta(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        "uuid, match_prefix, permission, value (1/0), server, world, expiry (unix secs, 0=permanent), contexts JSON, only_temp (1/0)",
    ),
    (
        STMT_USER_META_CLEAR,
        "CALL beichen_perms_clear_user_meta(?, ?, ?, ?, ?, ?)",
        "uuid, match_prefix (or ALL_META), server, world, contexts JSON, only_temp (1/0)",
    ),
    (
        STMT_GROUP_META_SET,
        "CALL beichen_perms_set_group_meta(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        "group, match_prefix, permission, value (1/0), server, world, expiry (unix secs, 0=permanent), contexts JSON, only_temp (1/0)",
    ),
    (
        STMT_GROUP_META_CLEAR,
        "CALL beichen_perms_clear_group_meta(?, ?, ?, ?, ?, ?)",
        "group, match_prefix (or ALL_META), server, world, contexts JSON, only_temp (1/0)",
    ),
];

/// A resolved command holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holder {
    /// `name` is `Some(username)` when the player is online / username is known,
    /// and `None` when targeting an offline player by UUID alone.
    User { uuid: String, name: Option<String> },
    Group { name: String },
}

impl Holder {
    pub fn label(&self) -> String {
        match self {
            Holder::User { uuid, name } => format!("usuario {}", name.as_deref().unwrap_or(uuid)),
            Holder::Group { name } => format!("grupo {name}"),
        }
    }
}

/// Prefix or suffix meta node kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AffixKind {
    Prefix,
    Suffix,
}

impl AffixKind {
    fn marker(self) -> &'static str {
        match self {
            AffixKind::Prefix => "prefix.",
            AffixKind::Suffix => "suffix.",
        }
    }
    fn label(self) -> &'static str {
        match self {
            AffixKind::Prefix => "prefijo",
            AffixKind::Suffix => "sufijo",
        }
    }
}

/// Which category of meta nodes `meta clear` / `clearprefixes` / `clearsuffixes` removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaClearScope {
    All,
    Meta,
    Prefixes,
    Suffixes,
}

impl MetaClearScope {
    fn match_prefix(self) -> &'static str {
        match self {
            MetaClearScope::All => "ALL_META",
            MetaClearScope::Meta => "meta.",
            MetaClearScope::Prefixes => "prefix.",
            MetaClearScope::Suffixes => "suffix.",
        }
    }
    fn label(self) -> &'static str {
        match self {
            MetaClearScope::All => "todo meta/prefijos/sufijos",
            MetaClearScope::Meta => "nodos meta",
            MetaClearScope::Prefixes => "prefijos",
            MetaClearScope::Suffixes => "sufijos",
        }
    }
}

/// A parsed `/lp` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Help,
    Info,
    Sync,
    /// Local (no-network) editor substitute: `None` targets the sender, `Some` an explicit holder.
    Editor(Option<Holder>),
    /// `Some(true/false)` sets verbose, `None` toggles it.
    Verbose(Option<bool>),
    /// Top-level `/lp tree` (the sender's own holder, resolved by the glue).
    TreeSender,
    UserInfo(Holder),
    UserTree(Holder),
    GroupInfo(Holder),
    GroupTree(Holder),
    Check { holder: Holder, node: String },
    PermissionSet { holder: Holder, node: String, value: bool, expiry: i64, contexts: Vec<(String, String)> },
    PermissionUnset { holder: Holder, node: String, contexts: Vec<(String, String)> },
    ParentAdd { holder: Holder, group: String, expiry: i64, contexts: Vec<(String, String)> },
    ParentRemove { holder: Holder, group: String, contexts: Vec<(String, String)> },
    ParentSet { holder: Holder, group: String },
    MetaInfo(Holder),
    MetaSet {
        holder: Holder,
        key: String,
        value: String,
        expiry: i64,
        contexts: Vec<(String, String)>,
        only_temp: bool,
    },
    MetaUnset {
        holder: Holder,
        key: String,
        contexts: Vec<(String, String)>,
        only_temp: bool,
    },
    MetaClear {
        holder: Holder,
        scope: MetaClearScope,
        contexts: Vec<(String, String)>,
    },
    MetaAffixSet {
        holder: Holder,
        kind: AffixKind,
        priority: i32,
        text: String,
        replace: bool,
        expiry: i64,
        contexts: Vec<(String, String)>,
    },
    MetaAffixRemove {
        holder: Holder,
        kind: AffixKind,
        priority: i32,
        text: Option<String>,
        contexts: Vec<(String, String)>,
        only_temp: bool,
    },
    GroupCreate { name: String },
    GroupDelete { name: String },
}

impl Action {
    pub fn requires_admin(&self) -> bool {
        matches!(
            self,
            Action::Sync
                | Action::Editor(_)
                | Action::PermissionSet { .. }
                | Action::PermissionUnset { .. }
                | Action::ParentAdd { .. }
                | Action::ParentRemove { .. }
                | Action::ParentSet { .. }
                | Action::MetaSet { .. }
                | Action::MetaUnset { .. }
                | Action::MetaClear { .. }
                | Action::MetaAffixSet { .. }
                | Action::MetaAffixRemove { .. }
                | Action::GroupCreate { .. }
                | Action::GroupDelete { .. }
        )
    }
    pub fn requires_inspect(&self) -> bool {
        !self.requires_admin() && !matches!(self, Action::Help | Action::Info | Action::Verbose(_))
    }
    #[cfg(test)]
    pub fn is_write(&self) -> bool {
        matches!(
            self,
            Action::PermissionSet { .. }
                | Action::PermissionUnset { .. }
                | Action::ParentAdd { .. }
                | Action::ParentRemove { .. }
                | Action::ParentSet { .. }
                | Action::MetaSet { .. }
                | Action::MetaUnset { .. }
                | Action::MetaClear { .. }
                | Action::MetaAffixSet { .. }
                | Action::MetaAffixRemove { .. }
                | Action::GroupCreate { .. }
                | Action::GroupDelete { .. }
        )
    }
}

/// The three `/lp` permission nodes as resolved by the host API for one
/// sender (`player.has-permission`): an explicit snapshot/cache verdict
/// wins, otherwise the manifest `[permissions]` default (`op`) applies —
/// so an operator with an explicit deny arrives here with that node
/// `false`, never overridden by operator status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LpCaps {
    pub admin: bool,
    pub inspect: bool,
    pub verbose: bool,
}

impl LpCaps {
    /// `perms.admin` also satisfies the inspect and verbose nodes.
    pub fn can_inspect(self) -> bool {
        self.admin || self.inspect
    }
    pub fn can_verbose(self) -> bool {
        self.admin || self.verbose
    }
    /// The root gate behind every `lp` alias: the command is visible (and
    /// typed execution allowed) only with at least one of the three nodes.
    pub fn root_allowed(self) -> bool {
        self.can_inspect() || self.can_verbose()
    }

    /// Pre-parse subcommand capability check run BEFORE target/holder resolution,
    /// so senders lacking `perms.inspect` or `perms.admin` (for example a
    /// `perms.verbose`-only holder) cannot probe whether a player or group exists.
    pub fn pre_parse_gate(self, args: &[String]) -> Option<LpGate> {
        if !self.root_allowed() {
            return Some(LpGate::Root);
        }
        let Some(first) = args.first() else {
            return None;
        };
        match first.to_ascii_lowercase().as_str() {
            "help" | "info" => None,
            "verbose" => (!self.can_verbose()).then_some(LpGate::Verbose),
            "sync" | "reload" | "editor" => (!self.admin).then_some(LpGate::Admin),
            "tree" | "check" => (!self.can_inspect()).then_some(LpGate::Inspect),
            "group" => {
                if let Some(second) = args.get(1) {
                    let s = second.to_ascii_lowercase();
                    if s == "create" || s == "delete" {
                        return (!self.admin).then_some(LpGate::Admin);
                    }
                }
                if !self.can_inspect() {
                    return Some(LpGate::Inspect);
                }
                if let Some(third) = args.get(2) {
                    let s = third.to_ascii_lowercase();
                    if matches!(s.as_str(), "permission" | "parent" | "parents") && !self.admin {
                        return Some(LpGate::Admin);
                    }
                    if s == "meta" && !self.admin {
                        let is_info = args.get(3).is_some_and(|v| v.eq_ignore_ascii_case("info"));
                        if !is_info && args.get(3).is_some() {
                            return Some(LpGate::Admin);
                        }
                    }
                }
                None
            }
            "user" => {
                if !self.can_inspect() {
                    return Some(LpGate::Inspect);
                }
                if let Some(third) = args.get(2) {
                    let s = third.to_ascii_lowercase();
                    if matches!(s.as_str(), "permission" | "parent" | "parents") && !self.admin {
                        return Some(LpGate::Admin);
                    }
                    if s == "meta" && !self.admin {
                        let is_info = args.get(3).is_some_and(|v| v.eq_ignore_ascii_case("info"));
                        if !is_info && args.get(3).is_some() {
                            return Some(LpGate::Admin);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Why `action` is refused for these caps, or `None` to run it. The
    /// root gate comes first so `info`/`help` (which need no narrower
    /// node) are refused exactly like every other subcommand when the
    /// sender holds none of the three nodes.
    pub fn gate(self, action: &Action) -> Option<LpGate> {
        if !self.root_allowed() {
            return Some(LpGate::Root);
        }
        if matches!(action, Action::Verbose(_)) && !self.can_verbose() {
            return Some(LpGate::Verbose);
        }
        if action.requires_admin() && !self.admin {
            return Some(LpGate::Admin);
        }
        if action.requires_inspect() && !self.can_inspect() {
            return Some(LpGate::Inspect);
        }
        None
    }
}

/// One refused `/lp` execution gate (Spanish player text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpGate {
    Root,
    Verbose,
    Admin,
    Inspect,
}

impl LpGate {
    pub fn message(self) -> &'static str {
        match self {
            LpGate::Root => "Sin permiso para usar /lp (necesitas perms.inspect, perms.admin o perms.verbose).",
            LpGate::Verbose => "Sin permiso para usar verbose (necesitas perms.verbose o perms.admin).",
            LpGate::Admin => "Sin permiso para esta acción (necesitas perms.admin).",
            LpGate::Inspect => "Sin permiso para esta acción (necesitas perms.inspect o perms.admin).",
        }
    }
}

pub const HELP_LINES: &[&str] = &[
    "Permisos (/lp) — inspección:",
    "  /lp user <jugador> info|tree|check <nodo>|meta info",
    "  /lp group <grupo> info|tree|check <nodo>|meta info",
    "  /lp check <jugador> <nodo>   ·   /lp tree [user <jugador>|group <grupo>]",
    "Gestión (requiere perms.admin y autoridad de escritura):",
    "  /lp user <jugador> permission set <nodo> [true|false] [temp <duración>] [clave=valor ...]",
    "  /lp user <jugador> permission unset <nodo> [clave=valor ...]",
    "  /lp user <jugador> parent add|remove|set <grupo> [temp <duración>]",
    "  /lp user|group <objetivo> meta set|settemp <clave> <valor> [duración] [clave=valor ...]",
    "  /lp user|group <objetivo> meta unset|unsettemp <clave>   ·   meta clear [all|meta|prefixes|suffixes]",
    "  /lp user|group <objetivo> meta setprefix|addprefix|addtempprefix <prioridad> <prefijo> [duración] [ctx...]",
    "  /lp user|group <objetivo> meta removeprefix|removetempprefix <prioridad> [prefijo]   ·   clearprefixes",
    "  /lp user|group <objetivo> meta setsuffix|addsuffix|addtempsuffix <prioridad> <sufijo> [duración] [ctx...]",
    "  /lp user|group <objetivo> meta removesuffix|removetempsuffix <prioridad> [sufijo]   ·   clearsuffixes",
    "  /lp group <grupo> permission set|unset ...   ·   /lp group <grupo> parent add|remove <grupo>",
    "  /lp group create|delete <grupo>   ·   /lp editor [user <jugador>|group <grupo>] (local, sin web)",
    "  /lp sync (recargar)   ·   /lp verbose [on|off]   ·   /lp info",
    "Duraciones: 30s, 10m, 2h, 7d, 1w (combinables, ej. 1h30m). Contextos: server=, world=, gamemode=, dimension-type=.",
    "Comillas: usa \"...\" o '...' para prefijos/sufijos con espacios o emoticonos (ej. \"&6⭐ [VIP] \").",
];

fn err(msg: &str) -> String {
    msg.to_string()
}

/// Parse one duration (`30s`, `10m`, `2h`, `7d`, `1w`, combined `1h30m`, or plain seconds).
/// Returns whole seconds in `1..=10 years`, else `None`.
pub fn parse_duration_secs(text: &str) -> Option<i64> {
    let t = text.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let plain: Result<i64, _> = t.parse();
    let mut total: i64 = 0;
    let mut rest = t.as_str();
    let mut any = false;
    while !rest.is_empty() {
        let digits: usize = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        let value: i64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit_len = rest.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
        if unit_len == 0 {
            if !rest.is_empty() || any {
                return None;
            }
            total = total.checked_add(value)?;
            any = true;
            break;
        }
        let mult = match &rest[..unit_len] {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            "w" => 604_800,
            _ => return None,
        };
        total = total.checked_add(value.checked_mul(mult)?)?;
        any = true;
        rest = &rest[unit_len..];
    }
    let _ = plain;
    if any && (1..=315_360_000).contains(&total) {
        Some(total)
    } else {
        None
    }
}

/// Human remaining-time text for an expiry (`nunca`, `expirado`, `en 2d 3h`…).
pub fn expiry_text(expiry: i64, now: i64) -> String {
    if expiry == 0 {
        return "nunca".into();
    }
    let mut left = expiry - now;
    if left <= 0 {
        return "expirado".into();
    }
    let mut parts = Vec::new();
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)] {
        if left >= size {
            parts.push(format!("{}{}", left / size, unit));
            left %= size;
        }
    }
    format!("en {}", parts.join(" "))
}

/// Whether `node` is a syntactically usable permission node (lowercased in place by callers).
pub fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 200
        && node.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*'))
        && node.bytes().any(|b| b.is_ascii_alphanumeric() || b == b'*')
}

pub fn valid_group_name(name: &str) -> bool {
    let n = normalize_group(name);
    !n.is_empty()
        && n.len() <= 64
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        && name.trim() == name
        && !name.is_empty()
}

struct Cursor<'a> {
    args: &'a [String],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let value = self.args.get(self.pos).map(String::as_str);
        if value.is_some() {
            self.pos += 1;
        }
        value
    }
    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.pos).map(String::as_str)
    }
    fn rest(&self) -> &'a [String] {
        &self.args[self.pos..]
    }
}

/// Scan the tail of a `permission set/unset` or `parent` command: an optional
/// `true|false`, an optional `temp <duration>` (or a bare duration), and
/// `key=value` context pairs (optionally after a literal `in`).
fn scan_tail(
    tail: &[String],
    now: i64,
    allow_value: bool,
    allow_duration: bool,
) -> Result<(bool, i64, Vec<(String, String)>), String> {
    let mut value = true;
    let mut expiry = 0i64;
    let mut contexts: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < tail.len() {
        let tok = tail[i].as_str();
        let lower = tok.to_ascii_lowercase();
        match lower.as_str() {
            "in" => {}
            "true" | "false" if allow_value => value = lower == "true",
            "temp" if allow_duration => {
                let dur = tail.get(i + 1).ok_or_else(|| err("Falta la duración tras `temp` (ej. temp 7d)."))?;
                let secs = parse_duration_secs(dur)
                    .ok_or_else(|| err(&format!("Duración no válida: {dur} (ej. 30s, 10m, 2h, 7d).")))?;
                expiry = now.saturating_add(secs);
                i += 1;
            }
            _ if tok.contains('=') => {
                let (key, val) = tok.split_once('=').unwrap();
                if key.trim().is_empty() || val.trim().is_empty() {
                    return Err(format!("Contexto no válido: {tok} (formato clave=valor)."));
                }
                contexts.push((key.trim().to_ascii_lowercase(), val.trim().to_ascii_lowercase()));
            }
            _ => match parse_duration_secs(tok) {
                Some(secs) if allow_value || allow_duration => expiry = now.saturating_add(secs),
                _ => return Err(format!("Argumento no reconocido: {tok}.")),
            },
        }
        i += 1;
    }
    Ok((value, expiry, contexts))
}

fn resolve_holder(
    kind_user: bool,
    raw: &str,
    resolve: &mut dyn FnMut(bool, &str) -> Result<Holder, String>,
) -> Result<Holder, String> {
    if !kind_user && !valid_group_name(raw) {
        return Err(format!("Nombre de grupo no válido: {raw}."));
    }
    resolve(kind_user, raw)
}

/// Parse `/lp` arguments (without the label). `resolve(true, raw)` resolves a
/// user target, `resolve(false, raw)` a group target. `now` is unix seconds.
pub fn parse(
    args: &[String],
    now: i64,
    resolve: &mut dyn FnMut(bool, &str) -> Result<Holder, String>,
) -> Result<Action, String> {
    let mut cur = Cursor { args, pos: 0 };
    let Some(first) = cur.next() else {
        return Ok(Action::Help);
    };
    let head = first.to_ascii_lowercase();
    match head.as_str() {
        "help" => Ok(Action::Help),
        "info" => Ok(Action::Info),
        "sync" | "reload" => Ok(Action::Sync),
        "editor" => match cur.peek().map(str::to_ascii_lowercase).as_deref() {
            None => Ok(Action::Editor(None)),
            Some("user") => {
                let _ = cur.next();
                let target = cur.next().ok_or_else(|| err("Falta el jugador: /lp editor user <jugador>."))?;
                Ok(Action::Editor(Some(resolve_holder(true, target, resolve)?)))
            }
            Some("group") => {
                let _ = cur.next();
                let target = cur.next().ok_or_else(|| err("Falta el grupo: /lp editor group <grupo>."))?;
                Ok(Action::Editor(Some(resolve_holder(false, target, resolve)?)))
            }
            Some(_) => Err("Uso: /lp editor [user <jugador>|group <grupo>].".into()),
        },
        "verbose" => {
            let tail = cur.rest();
            match tail.first().map(|s| s.to_ascii_lowercase()) {
                None => Ok(Action::Verbose(None)),
                Some(t) if t == "on" || t == "true" => Ok(Action::Verbose(Some(true))),
                Some(t) if t == "off" || t == "false" => Ok(Action::Verbose(Some(false))),
                Some(t) if t == "toggle" => Ok(Action::Verbose(None)),
                Some(t) => Err(format!("Uso: /lp verbose [on|off|toggle] (recibido: {t}).")),
            }
        }
        "tree" => {
            match (cur.peek().map(str::to_ascii_lowercase).as_deref(), cur.args.len()) {
                (None, _) => Ok(Action::TreeSender),
                (Some(k), 2) if k == "user" || k == "group" => {
                    let _ = cur.next();
                    Err("Falta el objetivo: /lp tree user <jugador> o /lp tree group <grupo>.".into())
                }
                (Some(k), _) if k == "user" => {
                    let _ = cur.next();
                    let target = cur.next().ok_or_else(|| err("Falta el jugador: /lp tree user <jugador>."))?;
                    Ok(Action::UserTree(resolve_holder(true, target, resolve)?))
                }
                (Some(k), _) if k == "group" => {
                    let _ = cur.next();
                    let target = cur.next().ok_or_else(|| err("Falta el grupo: /lp tree group <grupo>."))?;
                    Ok(Action::GroupTree(resolve_holder(false, target, resolve)?))
                }
                _ => Err("Uso: /lp tree [user <jugador>|group <grupo>].".into()),
            }
        }
        "check" => {
            let target = cur.next().ok_or_else(|| err("Uso: /lp check <jugador> <nodo>."))?;
            let holder = resolve_holder(true, target, resolve)?;
            let node = cur.next().ok_or_else(|| err("Falta el nodo: /lp check <jugador> <nodo>."))?;
            let node = checked_node(node)?;
            Ok(Action::Check { holder, node })
        }
        "user" | "group" => {
            let is_user = head == "user";
            // `/lp group create|delete <grupo>` management forms.
            if !is_user {
                if let Some(sub) = cur.peek().map(str::to_ascii_lowercase) {
                    if sub == "create" || sub == "delete" {
                        let _ = cur.next();
                        let name = cur.next().ok_or_else(|| err("Falta el nombre del grupo."))?;
                        if !valid_group_name(name) {
                            return Err(format!("Nombre de grupo no válido: {name}."));
                        }
                        return Ok(if sub == "create" {
                            Action::GroupCreate { name: normalize_group(name) }
                        } else {
                            Action::GroupDelete { name: normalize_group(name) }
                        });
                    }
                }
            }
            let target = cur.next().ok_or_else(|| {
                err(if is_user { "Falta el jugador: /lp user <jugador> ..." } else { "Falta el grupo: /lp group <grupo> ..." })
            })?;
            let holder = resolve_holder(is_user, target, resolve)?;
            let sub_raw = cur.next().ok_or_else(|| err("Falta la acción (info, tree, check, permission, parent, meta)."))?;
            let sub = sub_raw.to_ascii_lowercase();
            match sub.as_str() {
                "info" => Ok(if is_user { Action::UserInfo(holder) } else { Action::GroupInfo(holder) }),
                "tree" => Ok(if is_user { Action::UserTree(holder) } else { Action::GroupTree(holder) }),
                "check" => {
                    let node = cur.next().ok_or_else(|| err("Falta el nodo: check <nodo>."))?;
                    Ok(Action::Check { holder, node: checked_node(node)? })
                }
                "permission" => {
                    let verb = cur.next().ok_or_else(|| err("Uso: permission set|unset <nodo> ..."))?;
                    let verb = verb.to_ascii_lowercase();
                    let node = cur.next().ok_or_else(|| err("Falta el nodo de permiso."))?;
                    let node = checked_node(node)?;
                    match verb.as_str() {
                        "set" | "add" => {
                            let (value, expiry, contexts) = scan_tail(cur.rest(), now, true, true)?;
                            Ok(Action::PermissionSet { holder, node, value, expiry, contexts })
                        }
                        "unset" | "remove" | "delete" => {
                            let (_, _, contexts) = scan_tail(cur.rest(), now, false, false)?;
                            Ok(Action::PermissionUnset { holder, node, contexts })
                        }
                        _ => Err(format!("Verbo no reconocido: {verb} (usa set o unset).")),
                    }
                }
                "parent" | "parents" => {
                    let verb = cur.next().ok_or_else(|| err("Uso: parent add|remove|set <grupo> ..."))?;
                    let verb = verb.to_ascii_lowercase();
                    let group_raw = cur.next().ok_or_else(|| err("Falta el grupo padre."))?;
                    if !valid_group_name(group_raw) {
                        return Err(format!("Nombre de grupo no válido: {group_raw}."));
                    }
                    let group = normalize_group(group_raw);
                    match verb.as_str() {
                        "add" | "addtemp" => {
                            let (_, expiry, contexts) = scan_tail(cur.rest(), now, false, true)?;
                            if verb == "addtemp" && expiry == 0 {
                                return Err("`addtemp` necesita una duración: parent addtemp <grupo> <duración>.".into());
                            }
                            Ok(Action::ParentAdd { holder, group, expiry, contexts })
                        }
                        "remove" | "removetemp" | "delete" => {
                            let (_, _, contexts) = scan_tail(cur.rest(), now, false, false)?;
                            Ok(Action::ParentRemove { holder, group, contexts })
                        }
                        "set" => {
                            if matches!(holder, Holder::Group { .. }) {
                                return Err("`parent set` solo aplica a usuarios; en grupos usa add/remove.".into());
                            }
                            if !cur.rest().is_empty() {
                                return Err("`parent set` no admite duración ni contextos: sustituye todos los padres por uno global permanente.".into());
                            }
                            Ok(Action::ParentSet { holder, group })
                        }
                        _ => Err(format!("Verbo no reconocido: {verb} (usa add, remove o set).")),
                    }
                }
                "meta" => parse_meta_command(holder, cur.rest(), now),
                _ => Err(format!("Acción no reconocida: {sub_raw} (info, tree, check, permission, parent, meta).")),
            }
        }
        other => Err(format!("Subcomando no reconocido: {other}. Escribe /lp help.")),
    }
}

fn checked_node(raw: &str) -> Result<String, String> {
    let node = raw.trim().to_ascii_lowercase();
    if valid_node(&node) {
        Ok(node)
    } else {
        Err(format!("Nodo de permiso no válido: {raw}."))
    }
}

/// Validate a meta key (lowercased by callers). Dots are allowed and escaped in storage keys.
pub fn valid_meta_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && !key.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validate a meta value or prefix/suffix text (preserves colors, MiniMessage tags, spaces, and Unicode).
pub fn valid_meta_value(text: &str) -> bool {
    !text.is_empty()
        && !text.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
        && escape_meta(text).len() <= 450
}

fn checked_meta_key(raw: &str) -> Result<String, String> {
    let key = raw.trim().to_ascii_lowercase();
    if valid_meta_key(&key) {
        Ok(key)
    } else {
        Err(format!("Clave meta no válida: {raw}."))
    }
}

fn checked_meta_value(text: String, label: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err(format!("El {label} no puede estar vacío."));
    }
    if !valid_meta_value(&text) {
        return Err(format!("El {label} no es válido (sin saltos de línea/NUL y máximo 450 bytes escapados)."));
    }
    Ok(text)
}

/// Consume one meta value or prefix/suffix text starting at `tokens[*pos]`.
/// Re-joins whitespace-split tokens when surrounded by matching `"` or `'` quotes,
/// supporting `\"`, `\'`, and `\\` escapes inside quoted strings.
fn consume_meta_value(tokens: &[String], pos: &mut usize, label: &str) -> Result<String, String> {
    let first = tokens
        .get(*pos)
        .ok_or_else(|| format!("Falta el {label}."))?;
    let mut chars = first.chars();
    let Some(quote @ ('"' | '\'')) = chars.next() else {
        *pos += 1;
        return checked_meta_value(first.clone(), label);
    };

    let mut out = String::new();
    let mut escaped = false;
    let mut tok_idx = *pos;
    loop {
        let slice = if tok_idx == *pos { &first[quote.len_utf8()..] } else { tokens[tok_idx].as_str() };
        for (idx, ch) in slice.char_indices() {
            if escaped {
                if ch == quote || ch == '\\' {
                    out.push(ch);
                } else {
                    out.push('\\');
                    out.push(ch);
                }
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                if idx + ch.len_utf8() != slice.len() {
                    return Err(format!("Texto inesperado tras la comilla de cierre en {label}."));
                }
                *pos = tok_idx + 1;
                return checked_meta_value(out, label);
            }
            out.push(ch);
        }
        tok_idx += 1;
        if tok_idx >= tokens.len() {
            return Err(format!("Comilla sin cerrar en el {label}."));
        }
        // Tokens came from whitespace splitting, so restore the separating space.
        out.push(' ');
    }
}

fn parse_priority(raw: &str) -> Result<i32, String> {
    raw.trim()
        .parse::<i32>()
        .map_err(|_| format!("Prioridad no válida: {raw} (usa un número entero, ej. 100)."))
}

fn is_context_start(tokens: &[String], pos: usize) -> bool {
    let Some(tok) = tokens.get(pos) else {
        return false;
    };
    if tok.starts_with('"') || tok.starts_with('\'') {
        return false;
    }
    if tok.contains('=') {
        return true;
    }
    tok.eq_ignore_ascii_case("in") && tokens.get(pos + 1).is_some_and(|n| n.contains('='))
}

fn parse_meta_command(holder: Holder, args: &[String], now: i64) -> Result<Action, String> {
    let Some(verb_raw) = args.first() else {
        return Err("Uso: meta info|set|settemp|unset|unsettemp|clear|setprefix|addprefix|addtempprefix|removeprefix|removetempprefix|clearprefixes|setsuffix|addsuffix|addtempsuffix|removesuffix|removetempsuffix|clearsuffixes ...".into());
    };
    let verb = verb_raw.to_ascii_lowercase();
    let tail = &args[1..];
    match verb.as_str() {
        "info" => {
            if !tail.is_empty() {
                return Err("Uso: meta info.".into());
            }
            Ok(Action::MetaInfo(holder))
        }
        "set" | "settemp" => {
            let is_temp = verb == "settemp";
            let mut pos = 0;
            let key_raw = tail.get(pos).ok_or_else(|| {
                err(if is_temp {
                    "Uso: meta settemp <clave> <valor> <duración> [clave=valor ...]."
                } else {
                    "Uso: meta set <clave> <valor> [temp <duración>] [clave=valor ...]."
                })
            })?;
            let key = checked_meta_key(key_raw)?;
            pos += 1;
            let value = consume_meta_value(tail, &mut pos, "valor")?;
            let (_, expiry, contexts) = scan_tail(&tail[pos..], now, false, true)?;
            if is_temp && expiry == 0 {
                return Err("`settemp` necesita una duración: meta settemp <clave> <valor> <duración>.".into());
            }
            Ok(Action::MetaSet {
                holder,
                key,
                value,
                expiry,
                contexts,
                only_temp: is_temp,
            })
        }
        "unset" | "unsettemp" => {
            let is_temp = verb == "unsettemp";
            let key_raw = tail.first().ok_or_else(|| {
                err(if is_temp {
                    "Uso: meta unsettemp <clave> [clave=valor ...]."
                } else {
                    "Uso: meta unset <clave> [clave=valor ...]."
                })
            })?;
            let key = checked_meta_key(key_raw)?;
            let (_, _, contexts) = scan_tail(&tail[1..], now, false, false)?;
            Ok(Action::MetaUnset { holder, key, contexts, only_temp: is_temp })
        }
        "clear" => {
            let (scope, ctx_start) = match tail.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                None => (MetaClearScope::All, 0),
                Some("all") => (MetaClearScope::All, 1),
                Some("meta") => (MetaClearScope::Meta, 1),
                Some("prefix" | "prefixes") => (MetaClearScope::Prefixes, 1),
                Some("suffix" | "suffixes") => (MetaClearScope::Suffixes, 1),
                Some(_) if is_context_start(tail, 0) => (MetaClearScope::All, 0),
                Some(other) => {
                    return Err(format!("Tipo no reconocido en `meta clear`: {other} (usa all, meta, prefixes o suffixes)."));
                }
            };
            let (_, _, contexts) = scan_tail(&tail[ctx_start..], now, false, false)?;
            Ok(Action::MetaClear { holder, scope, contexts })
        }
        "clearprefixes" => {
            let (_, _, contexts) = scan_tail(tail, now, false, false)?;
            Ok(Action::MetaClear { holder, scope: MetaClearScope::Prefixes, contexts })
        }
        "clearsuffixes" => {
            let (_, _, contexts) = scan_tail(tail, now, false, false)?;
            Ok(Action::MetaClear { holder, scope: MetaClearScope::Suffixes, contexts })
        }
        "setprefix" | "addprefix" | "addtempprefix" | "setsuffix" | "addsuffix" | "addtempsuffix" => {
            let kind = if verb.ends_with("prefix") { AffixKind::Prefix } else { AffixKind::Suffix };
            let replace = verb.starts_with("set");
            let is_temp = verb.contains("temp");
            let mut pos = 0;
            let prio_raw = tail.get(pos).ok_or_else(|| {
                format!("Uso: meta {verb} <prioridad> <{}>{} [clave=valor ...].", kind.label(), if is_temp { " <duración>" } else { "" })
            })?;
            let priority = parse_priority(prio_raw)?;
            pos += 1;
            let text = consume_meta_value(tail, &mut pos, kind.label())?;
            let (_, expiry, contexts) = scan_tail(&tail[pos..], now, false, true)?;
            if is_temp && expiry == 0 {
                return Err(format!("`{verb}` necesita una duración: meta {verb} <prioridad> <{}> <duración>.", kind.label()));
            }
            Ok(Action::MetaAffixSet { holder, kind, priority, text, replace, expiry, contexts })
        }
        "removeprefix" | "removetempprefix" | "removesuffix" | "removetempsuffix" => {
            let kind = if verb.ends_with("prefix") { AffixKind::Prefix } else { AffixKind::Suffix };
            let is_temp = verb.contains("temp");
            let mut pos = 0;
            let prio_raw = tail.get(pos).ok_or_else(|| {
                if is_temp {
                    format!("Uso: meta {verb} <prioridad> [clave=valor ...].")
                } else {
                    format!("Uso: meta {verb} <prioridad> [{}] [clave=valor ...].", kind.label())
                }
            })?;
            let priority = parse_priority(prio_raw)?;
            pos += 1;
            let text = if !is_temp && pos < tail.len() && !is_context_start(tail, pos) {
                Some(consume_meta_value(tail, &mut pos, kind.label())?)
            } else {
                None
            };
            let (_, _, contexts) = scan_tail(&tail[pos..], now, false, false)?;
            Ok(Action::MetaAffixRemove { holder, kind, priority, text, contexts, only_temp: is_temp })
        }
        other => Err(format!("Subcomando meta no reconocido: {other} (info, set, settemp, unset, unsettemp, clear, setprefix, addprefix, addtempprefix, removeprefix, removetempprefix, clearprefixes, setsuffix, addsuffix, addtempsuffix, removesuffix, removetempsuffix, clearsuffixes).")),
    }
}

/// Split context pairs into the `server`/`world` columns plus the contexts JSON
/// (remaining pairs, sorted keys, sorted unique lowercase values; `{}` when empty).
pub fn split_contexts(pairs: &[(String, String)]) -> (String, String, String) {
    let mut server = "global".to_string();
    let mut world = "global".to_string();
    let mut rest: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut seen_server = false;
    let mut seen_world = false;
    for (key, value) in pairs {
        let k = key.to_ascii_lowercase();
        let v = value.to_ascii_lowercase();
        match k.as_str() {
            "server" if !seen_server => {
                server = v;
                seen_server = true;
            }
            "world" if !seen_world => {
                world = v;
                seen_world = true;
            }
            _ => {
                rest.entry(k).or_default().insert(v);
            }
        }
    }
    let json = if rest.is_empty() {
        "{}".to_string()
    } else {
        // The serialized context is part of the row key: LuckPerms stores one
        // value as a scalar, and multiple values as a sorted array.
        let map: BTreeMap<_, _> = rest.into_iter().map(|(key, mut values)| {
            let json = if values.len() == 1 {
                serde_json::Value::String(values.pop_first().expect("one context value"))
            } else {
                serde_json::Value::Array(values.into_iter().map(serde_json::Value::String).collect())
            };
            (key, json)
        }).collect();
        serde_json::to_string(&map).expect("context keys and values are strings")
    };
    (server, world, json)
}

/// One planned write: an operator-named statement plus its string parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritePlan {
    pub statement: &'static str,
    pub params: Vec<String>,
    pub description: String,
    /// Refresh only this user (uuid) after success; `None` refreshes all online.
    pub refresh_user: Option<String>,
}

fn set_params(
    holder: &Holder,
    node: &str,
    value: bool,
    expiry: i64,
    contexts: &[(String, String)],
) -> (&'static str, Vec<String>) {
    let (server, world, json) = split_contexts(contexts);
    let flag = if value { "1" } else { "0" };
    match holder {
        Holder::User { uuid, .. } => (
            STMT_USER_PERMISSION_SET,
            vec![uuid.clone(), node.into(), flag.into(), server, world, expiry.to_string(), json],
        ),
        Holder::Group { name } => (
            STMT_GROUP_PERMISSION_SET,
            vec![name.clone(), node.into(), flag.into(), server, world, expiry.to_string(), json],
        ),
    }
}

fn unset_params(holder: &Holder, node: &str, contexts: &[(String, String)]) -> (&'static str, Vec<String>) {
    let (server, world, json) = split_contexts(contexts);
    match holder {
        Holder::User { uuid, .. } => (
            STMT_USER_PERMISSION_UNSET,
            vec![uuid.clone(), node.into(), server, world, json],
        ),
        Holder::Group { name } => (
            STMT_GROUP_PERMISSION_UNSET,
            vec![name.clone(), node.into(), server, world, json],
        ),
    }
}

fn meta_set_params(
    holder: &Holder,
    match_prefix: &str,
    node: &str,
    value: bool,
    expiry: i64,
    contexts: &[(String, String)],
    only_temp: bool,
) -> (&'static str, Vec<String>) {
    let (server, world, json) = split_contexts(contexts);
    let flag = if value { "1" } else { "0" };
    let temp_flag = if only_temp { "1" } else { "0" };
    match holder {
        Holder::User { uuid, .. } => (
            STMT_USER_META_SET,
            vec![
                uuid.clone(),
                match_prefix.into(),
                node.into(),
                flag.into(),
                server,
                world,
                expiry.to_string(),
                json,
                temp_flag.into(),
            ],
        ),
        Holder::Group { name } => (
            STMT_GROUP_META_SET,
            vec![
                name.clone(),
                match_prefix.into(),
                node.into(),
                flag.into(),
                server,
                world,
                expiry.to_string(),
                json,
                temp_flag.into(),
            ],
        ),
    }
}

fn meta_clear_params(
    holder: &Holder,
    match_prefix: &str,
    contexts: &[(String, String)],
    only_temp: bool,
) -> (&'static str, Vec<String>) {
    let (server, world, json) = split_contexts(contexts);
    let temp_flag = if only_temp { "1" } else { "0" };
    match holder {
        Holder::User { uuid, .. } => (
            STMT_USER_META_CLEAR,
            vec![uuid.clone(), match_prefix.into(), server, world, json, temp_flag.into()],
        ),
        Holder::Group { name } => (
            STMT_GROUP_META_CLEAR,
            vec![name.clone(), match_prefix.into(), server, world, json, temp_flag.into()],
        ),
    }
}

/// Plan the single named statement for a write action (`None` for non-writes).
pub fn build_write(action: &Action) -> Option<WritePlan> {
    let refresh_user = match action {
        Action::PermissionSet { holder, .. }
        | Action::PermissionUnset { holder, .. }
        | Action::ParentAdd { holder, .. }
        | Action::ParentRemove { holder, .. }
        | Action::ParentSet { holder, .. }
        | Action::MetaSet { holder, .. }
        | Action::MetaUnset { holder, .. }
        | Action::MetaClear { holder, .. }
        | Action::MetaAffixSet { holder, .. }
        | Action::MetaAffixRemove { holder, .. } => match holder {
            Holder::User { uuid, .. } => Some(uuid.clone()),
            Holder::Group { .. } => None,
        },
        _ => None,
    };
    let (statement, params, description) = match action {
        Action::PermissionSet { holder, node, value, expiry, contexts } => {
            let (s, p) = set_params(holder, node, *value, *expiry, contexts);
            (s, p, format!("{}: {} = {}", holder.label(), node, value))
        }
        Action::PermissionUnset { holder, node, contexts } => {
            let (s, p) = unset_params(holder, node, contexts);
            (s, p, format!("{}: quitar {}", holder.label(), node))
        }
        Action::ParentAdd { holder, group, expiry, contexts } => {
            let node = format!("group.{group}");
            let (s, p) = set_params(holder, &node, true, *expiry, contexts);
            (s, p, format!("{}: heredar {}", holder.label(), group))
        }
        Action::ParentRemove { holder, group, contexts } => {
            let node = format!("group.{group}");
            let (s, p) = unset_params(holder, &node, contexts);
            (s, p, format!("{}: dejar de heredar {}", holder.label(), group))
        }
        Action::ParentSet { holder, group } => match holder {
            Holder::User { uuid, name } => (
                STMT_USER_PARENT_SET,
                vec![uuid.clone(), name.clone().unwrap_or_default(), group.clone()],
                format!("{}: único padre {} (primario)", holder.label(), group),
            ),
            Holder::Group { .. } => return None,
        },
        Action::MetaSet { holder, key, value, expiry, contexts, only_temp } => {
            let match_prefix = format!("meta.{}.", escape_meta(key));
            let node = format!("{match_prefix}{}", escape_meta(value));
            let (s, p) = meta_set_params(holder, &match_prefix, &node, true, *expiry, contexts, *only_temp);
            (s, p, format!("{}: meta {key} = {value}", holder.label()))
        }
        Action::MetaUnset { holder, key, contexts, only_temp } => {
            let match_prefix = format!("meta.{}.", escape_meta(key));
            let (s, p) = meta_clear_params(holder, &match_prefix, contexts, *only_temp);
            let what = if *only_temp { "quitar meta temporal" } else { "quitar meta" };
            (s, p, format!("{}: {what} {key}", holder.label()))
        }
        Action::MetaClear { holder, scope, contexts } => {
            let (s, p) = meta_clear_params(holder, scope.match_prefix(), contexts, false);
            (s, p, format!("{}: limpiar {}", holder.label(), scope.label()))
        }
        Action::MetaAffixSet { holder, kind, priority, text, replace, expiry, contexts } => {
            let node = format!("{}{priority}.{}", kind.marker(), escape_meta(text));
            if *replace {
                let (s, p) = meta_set_params(holder, kind.marker(), &node, true, *expiry, contexts, false);
                (s, p, format!("{}: establecer {} ({priority}) = {text}", holder.label(), kind.label()))
            } else {
                let (s, p) = set_params(holder, &node, true, *expiry, contexts);
                (s, p, format!("{}: añadir {} ({priority}) = {text}", holder.label(), kind.label()))
            }
        }
        Action::MetaAffixRemove { holder, kind, priority, text, contexts, only_temp } => match text {
            Some(t) if !*only_temp => {
                let node = format!("{}{priority}.{}", kind.marker(), escape_meta(t));
                let (s, p) = unset_params(holder, &node, contexts);
                (s, p, format!("{}: quitar {} ({priority}) = {t}", holder.label(), kind.label()))
            }
            _ => {
                let match_prefix = format!("{}{priority}.", kind.marker());
                let (s, p) = meta_clear_params(holder, &match_prefix, contexts, *only_temp);
                let what = if *only_temp { "quitar temporal" } else { "quitar" };
                (s, p, format!("{}: {what} {} de prioridad {priority}", holder.label(), kind.label()))
            }
        },
        Action::GroupCreate { name } => {
            (STMT_GROUP_CREATE, vec![name.clone()], format!("crear grupo {name}"))
        }
        Action::GroupDelete { name } => {
            (STMT_GROUP_DELETE, vec![name.clone()], format!("borrar grupo {name}"))
        }
        _ => return None,
    };
    Some(WritePlan { statement, params, description, refresh_user })
}

/// Whether an async write error proves that nothing was applied, or leaves the
/// outcome uncertain. The host bounds a write with a timeout: a server error
/// reply (including a procedure `SIGNAL` refusal, rolled back inside its
/// transaction) and a pre-send connection failure are definitive, while a
/// timeout or an interrupted task may still have committed on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The server/queue refused before any commit: nothing was modified.
    NotApplied,
    /// No confirmation arrived: the write may already be applied.
    Uncertain,
}

pub fn classify_write_error(error: &str) -> WriteOutcome {
    let e = error.trim();
    if e.starts_with("server error:") || e == "database unavailable" {
        WriteOutcome::NotApplied
    } else {
        WriteOutcome::Uncertain
    }
}

/// Effective verdict for `node` in a resolved snapshot: exact match first, then
/// the longest matching wildcard (`*`, `a.*`); `None` when unset.
pub fn check_verdict(nodes: &[(String, bool)], node: &str) -> Option<bool> {
    let node = node.to_ascii_lowercase();
    let mut best: Option<(usize, bool)> = None;
    for (key, value) in nodes {
        let key = key.to_ascii_lowercase();
        let matched = if key == node {
            usize::MAX
        } else if key == "*" {
            0
        } else if let Some(prefix) = key.strip_suffix(".*") {
            if node.starts_with(prefix) && node.as_bytes().get(prefix.len()) == Some(&b'.') {
                prefix.len()
            } else {
                continue;
            }
        } else {
            continue;
        };
        if best.is_none_or(|(len, _)| matched > len) {
            best = Some((matched, *value));
        }
    }
    best.map(|(_, v)| v)
}

fn node_line(node: &PermNode, now: i64) -> String {
    let verdict = if node.value { "true" } else { "false" };
    let mut line = format!("{} = {} (expira: {})", node.key(), verdict, expiry_text(node.expiry, now));
    if node.set.is_invalid() {
        line.push_str(" [contextos no válidos]");
    } else if !node.set.pairs().is_empty() {
        let pairs: Vec<String> = node.set.pairs().iter().map(|(k, v)| format!("{k}={v}")).collect();
        line.push_str(&format!(" [{}]", pairs.join(", ")));
    }
    line
}

/// Own rows of a holder, one display line each, in stored order.
pub fn own_node_lines(rows: &[PermNode], now: i64) -> Vec<String> {
    rows.iter().map(|n| node_line(n, now)).collect()
}

/// `info` lines for a user from cached rows + resolution.
pub fn user_info_lines(
    name: &str,
    uuid: &str,
    rows: &[PermNode],
    resolved: &Resolved,
    ctx: &Context,
    now: i64,
) -> Vec<String> {
    let mut lines = vec![
        format!("Usuario {name} ({uuid})"),
        format!("  Grupo primario: {}", resolved.primary_group),
        format!(
            "  Contexto: server={} world={} dimension-type={} gamemode={}",
            ctx.server, ctx.world, ctx.dimension_type, ctx.gamemode
        ),
        format!("  Nodos propios ({}):", rows.len()),
    ];
    lines.extend(own_node_lines(rows, now).into_iter().map(|l| format!("    {l}")));
    lines.push(format!("  Nodos efectivos: {}", resolved.nodes.len()));
    lines
}

/// `info` lines for a group from its loaded rows.
pub fn group_info_lines(name: &str, rows: &[PermNode], now: i64) -> Vec<String> {
    let mut lines = vec![format!("Grupo {name}"), format!("  Nodos propios ({}):", rows.len())];
    lines.extend(own_node_lines(rows, now).into_iter().map(|l| format!("    {l}")));
    lines
}

fn meta_entry_suffix(node: &PermNode, now: i64) -> String {
    let mut extra = String::new();
    if !node.value {
        extra.push_str(" [false]");
    }
    if node.expiry != 0 {
        extra.push_str(&format!(" (expira: {})", expiry_text(node.expiry, now)));
    }
    if node.set.is_invalid() {
        extra.push_str(" [contextos no válidos]");
    } else if !node.set.pairs().is_empty() {
        let pairs: Vec<String> = node.set.pairs().iter().map(|(k, v)| format!("{k}={v}")).collect();
        extra.push_str(&format!(" [{}]", pairs.join(", ")));
    }
    extra
}

/// `meta info` lines for a user or group from its loaded rows and effective prefix/suffix.
pub fn meta_info_lines(
    holder_label: &str,
    rows: &[PermNode],
    effective_prefix: Option<&str>,
    effective_suffix: Option<&str>,
    now: i64,
) -> Vec<String> {
    let mut prefixes: Vec<(i32, &str, &PermNode)> = Vec::new();
    let mut suffixes: Vec<(i32, &str, &PermNode)> = Vec::new();
    let mut metas: Vec<(&str, &str, &PermNode)> = Vec::new();
    for node in rows {
        if let Some((p, text)) = node.prefix_entry() {
            prefixes.push((p, text, node));
        } else if let Some((p, text)) = node.suffix_entry() {
            suffixes.push((p, text, node));
        } else if let Some((k, v)) = node.meta_entry() {
            metas.push((k, v, node));
        }
    }
    prefixes.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    suffixes.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    metas.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

    let mut lines = vec![
        format!("Meta de {holder_label}"),
        format!("  Prefijo efectivo: {}", effective_prefix.unwrap_or("(ninguno)")),
        format!("  Sufijo efectivo: {}", effective_suffix.unwrap_or("(ninguno)")),
        format!("  Prefijos propios ({}):", prefixes.len()),
    ];
    for (p, text, node) in prefixes {
        lines.push(format!("    [{p}] {text}{}", meta_entry_suffix(node, now)));
    }
    lines.push(format!("  Sufijos propios ({}):", suffixes.len()));
    for (p, text, node) in suffixes {
        lines.push(format!("    [{p}] {text}{}", meta_entry_suffix(node, now)));
    }
    lines.push(format!("  Meta propio ({}):", metas.len()));
    for (k, v, node) in metas {
        lines.push(format!("    {k} = {v}{}", meta_entry_suffix(node, now)));
    }
    lines
}

fn tree_walk(
    holder_label: &str,
    own_rows: &[PermNode],
    groups: &GroupTable,
    ctx: &Context,
    now: i64,
    lines: &mut Vec<String>,
) {
    lines.push(holder_label.to_string());
    let mut queue: Vec<(String, usize)> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut level_rows: Vec<&PermNode> = own_rows.iter().collect();
    let mut depth = 0usize;
    loop {
        for node in &level_rows {
            if !node.live(now) {
                lines.push(format!("{}  {} (expirado)", "  ".repeat(depth + 1), node_line(node, now)));
                continue;
            }
            let applies = node.holds_in(ctx);
            lines.push(format!(
                "{}  {} {}",
                "  ".repeat(depth + 1),
                node_line(node, now),
                if applies { "" } else { "[contexto no aplica]" }
            ));
            if let (Some(target), true) = (node.group_target(), node.value) {
                if visited.insert(target.to_string()) {
                    queue.push((target.to_string(), depth + 1));
                }
            }
        }
        let Some((group, group_depth)) = queue.first().cloned() else { break };
        queue.remove(0);
        depth = group_depth;
        lines.push(format!("{}└ grupo {group}", "  ".repeat(depth)));
        match groups.get(&group) {
            Some(rows) => {
                level_rows = rows.iter().collect();
            }
            None => {
                lines.push(format!("{}  (grupo no cargado)", "  ".repeat(depth + 1)));
                level_rows = Vec::new();
            }
        }
    }
}

/// `tree` lines for a user: own nodes, then each inherited group breadth-first.
pub fn user_tree_lines(
    name: &str,
    own_rows: &[PermNode],
    groups: &GroupTable,
    resolved: &Resolved,
    ctx: &Context,
    now: i64,
) -> Vec<String> {
    let mut lines = vec![format!("Árbol de {name} (grupo primario: {})", resolved.primary_group)];
    tree_walk("Nodos propios:", own_rows, groups, ctx, now, &mut lines);
    lines
}

/// `tree` lines for a group.
pub fn group_tree_lines(name: &str, own_rows: &[PermNode], groups: &GroupTable, ctx: &Context, now: i64) -> Vec<String> {
    let mut lines = vec![format!("Árbol del grupo {name}")];
    tree_walk("Nodos propios:", own_rows, groups, ctx, now, &mut lines);
    lines
}

/// Completion context supplied by the glue (permissions already checked there).
#[derive(Clone, Default)]
pub struct CompleteCtx {
    pub can_inspect: bool,
    pub can_admin: bool,
    pub can_verbose: bool,
    pub online_names: Vec<String>,
    pub group_names: Vec<String>,
    /// Known node keys relevant to the current position (target snapshot / group rows).
    pub node_keys: Vec<String>,
}

fn finish(mut candidates: Vec<String>, typed: &str) -> Vec<String> {
    let typed = typed.to_ascii_lowercase();
    candidates.retain(|c| c.to_ascii_lowercase().starts_with(&typed));
    candidates.sort();
    candidates.dedup();
    candidates.truncate(100);
    candidates
}

/// Tab completion for `/lp` args (last element is the partial token; empty args = fresh partial).
pub fn complete(args: &[String], ctx: &CompleteCtx) -> Vec<String> {
    if !(ctx.can_admin || ctx.can_inspect || ctx.can_verbose) {
        return Vec::new();
    }
    let (typed, prior) = args.split_last().map_or(("", &[][..]), |(s, a)| (s.as_str(), a));
    let lower = |i: usize| prior.get(i).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let names = |v: &[String]| v.to_vec();
    if prior.is_empty() {
        let mut subs: Vec<String> = Vec::new();
        if ctx.can_inspect || ctx.can_admin {
            subs.extend(["user", "group", "check", "tree"].iter().map(|s| s.to_string()));
        }
        if ctx.can_admin {
            subs.extend(["sync", "editor"].iter().map(|s| s.to_string()));
        }
        if ctx.can_verbose || ctx.can_admin {
            subs.push("verbose".into());
        }
        subs.extend(["info", "help"].iter().map(|s| s.to_string()));
        return finish(subs, &typed);
    }
    match lower(0).as_str() {
        "verbose" if prior.len() == 1 && (ctx.can_verbose || ctx.can_admin) => {
            finish(vec!["on".into(), "off".into(), "toggle".into()], typed)
        }
        _ if !ctx.can_admin && !ctx.can_inspect => Vec::new(),
        "user" | "group" => {
            let is_user = lower(0) == "user";
            if prior.len() == 1 {
                let mut candidates = if is_user {
                    names(&ctx.online_names)
                } else {
                    names(&ctx.group_names)
                };
                if !is_user && ctx.can_admin {
                    candidates.push("create".to_string());
                    candidates.push("delete".to_string());
                }
                return finish(candidates, typed);
            }
            if !is_user {
                match lower(1).as_str() {
                    "delete" => {
                        if prior.len() == 2 && ctx.can_admin {
                            let deletable: Vec<String> = ctx
                                .group_names
                                .iter()
                                .filter(|g| !g.eq_ignore_ascii_case("default"))
                                .cloned()
                                .collect();
                            return finish(deletable, typed);
                        }
                        return Vec::new();
                    }
                    "create" => return Vec::new(),
                    _ => {}
                }
            }
            if prior.len() == 2 {
                let mut subs = vec!["info".to_string(), "tree".to_string(), "check".to_string(), "meta".to_string()];
                if ctx.can_admin {
                    subs.extend(["permission", "parent"].iter().map(|s| s.to_string()));
                }
                return finish(subs, typed);
            }
            match (lower(2).as_str(), prior.len()) {
                ("check", 3) => finish(names(&ctx.node_keys), &typed),
                ("meta", 3) => {
                    let mut v = vec!["info".to_string()];
                    if ctx.can_admin {
                        v.extend(
                            [
                                "set",
                                "settemp",
                                "unset",
                                "unsettemp",
                                "clear",
                                "setprefix",
                                "addprefix",
                                "addtempprefix",
                                "removeprefix",
                                "removetempprefix",
                                "clearprefixes",
                                "setsuffix",
                                "addsuffix",
                                "addtempsuffix",
                                "removesuffix",
                                "removetempsuffix",
                                "clearsuffixes",
                            ]
                            .iter()
                            .map(|s| s.to_string()),
                        );
                    }
                    finish(v, typed)
                }
                _ if !ctx.can_admin => Vec::new(),
                ("meta", 4) => match lower(3).as_str() {
                    "clear" => finish(
                        ["all", "meta", "prefix", "prefixes", "suffix", "suffixes"]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        typed,
                    ),
                    "unset" | "unsettemp" => {
                        let keys: Vec<String> = ctx
                            .node_keys
                            .iter()
                            .filter_map(|k| k.strip_prefix("meta."))
                            .filter_map(|rest| rest.split('.').next())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect();
                        finish(keys, typed)
                    }
                    "removeprefix" | "removetempprefix" => {
                        let prios: Vec<String> = ctx
                            .node_keys
                            .iter()
                            .filter_map(|k| k.strip_prefix("prefix."))
                            .filter_map(|rest| rest.split('.').next())
                            .filter(|s| s.parse::<i32>().is_ok())
                            .map(|s| s.to_string())
                            .collect();
                        finish(prios, typed)
                    }
                    "removesuffix" | "removetempsuffix" => {
                        let prios: Vec<String> = ctx
                            .node_keys
                            .iter()
                            .filter_map(|k| k.strip_prefix("suffix."))
                            .filter_map(|rest| rest.split('.').next())
                            .filter(|s| s.parse::<i32>().is_ok())
                            .map(|s| s.to_string())
                            .collect();
                        finish(prios, typed)
                    }
                    _ => Vec::new(),
                },
                ("permission", 3) => finish(vec!["set".into(), "unset".into()], typed),
                ("permission", 4) => finish(names(&ctx.node_keys), &typed),
                ("permission", 5) if lower(3) == "set" => {
                    finish(vec!["true".into(), "false".into(), "temp".into()], typed)
                }
                ("parent" | "parents", 3) => {
                    let mut v = vec!["add".into(), "remove".into(), "addtemp".into(), "removetemp".into()];
                    if is_user {
                        v.push("set".into());
                    }
                    finish(v, typed)
                }
                ("parent" | "parents", 4) => finish(names(&ctx.group_names), &typed),
                _ => Vec::new(),
            }
        }
        "check" => {
            if prior.len() == 1 {
                finish(names(&ctx.online_names), &typed)
            } else if prior.len() == 2 {
                finish(names(&ctx.node_keys), &typed)
            } else {
                Vec::new()
            }
        }
        "tree" => match (lower(1).as_str(), prior.len()) {
            ("", 1) => finish(vec!["user".into(), "group".into()], &typed),
            ("user", 2) => finish(names(&ctx.online_names), &typed),
            ("group", 2) => finish(names(&ctx.group_names), &typed),
            _ => Vec::new(),
        },
        "editor" if !ctx.can_admin => Vec::new(),
        "editor" => match (lower(1).as_str(), prior.len()) {
            ("", 1) => finish(vec!["user".into(), "group".into()], &typed),
            ("user", 2) => finish(names(&ctx.online_names), &typed),
            ("group", 2) => finish(names(&ctx.group_names), &typed),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

pub fn help_lines() -> Vec<String> {
    HELP_LINES.iter().map(|s| s.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::resolve_with;

    fn node(perm: &str, value: bool, expiry: i64) -> PermNode {
        PermNode::new(perm.into(), value, "global", "global", expiry, "{}")
    }

    fn resolver_user() -> impl FnMut(bool, &str) -> Result<Holder, String> {
        |is_user, raw| {
            if is_user {
                Ok(Holder::User {
                    uuid: "123e4567-e89b-12d3-a456-426614174000".into(),
                    name: Some(raw.into()),
                })
            } else {
                Ok(Holder::Group { name: normalize_group(raw) })
            }
        }
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn durations_parse_and_bound() {
        assert_eq!(parse_duration_secs("30s"), Some(30));
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("1h30m"), Some(5400));
        assert_eq!(parse_duration_secs("7d"), Some(604_800));
        assert_eq!(parse_duration_secs("1w"), Some(604_800));
        assert_eq!(parse_duration_secs("45"), Some(45));
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_duration_secs("0s"), None);
        assert_eq!(parse_duration_secs("10x"), None);
        assert_eq!(parse_duration_secs("999999999999d"), None);
        assert_eq!(parse_duration_secs("-5m"), None);
    }

    #[test]
    fn parse_user_permission_set_temp_and_contexts() {
        let mut r = resolver_user();
        let action = parse(
            &args(&["user", "Ana", "permission", "set", "app.join", "false", "temp", "7d", "server=hub", "gamemode=survival"]),
            1_700_000_000,
            &mut r,
        )
        .unwrap();
        assert_eq!(
            action,
            Action::PermissionSet {
                holder: Holder::User { uuid: "123e4567-e89b-12d3-a456-426614174000".into(), name: Some("Ana".into()) },
                node: "app.join".into(),
                value: false,
                expiry: 1_700_000_000 + 604_800,
                contexts: vec![("server".into(), "hub".into()), ("gamemode".into(), "survival".into())],
            }
        );
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_PERMISSION_SET);
        assert_eq!(
            plan.params,
            vec![
                "123e4567-e89b-12d3-a456-426614174000",
                "app.join",
                "0",
                "hub",
                "global",
                "1700604800",
                "{\"gamemode\":\"survival\"}"
            ]
        );
        assert!(action.requires_admin() && action.is_write());
    }

    #[test]
    fn parse_parent_addtemp_and_remove() {
        let mut r = resolver_user();
        let action = parse(&args(&["group", "vip", "parent", "addtemp", "donor", "2d"]), 1000, &mut r).unwrap();
        assert_eq!(
            action,
            Action::ParentAdd { holder: Holder::Group { name: "vip".into() }, group: "donor".into(), expiry: 1000 + 172_800, contexts: Vec::new() }
        );
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_GROUP_PERMISSION_SET);
        assert_eq!(plan.params[0], "vip");
        assert_eq!(plan.params[1], "group.donor");
        assert_eq!(plan.params[2], "1");

        let action = parse(&args(&["user", "Ana", "parent", "addtemp", "donor"]), 1000, &mut r).unwrap_err();
        assert!(action.contains("duración"), "addtemp sin duración: {action}");

        let action = parse(&args(&["user", "Ana", "parent", "remove", "donor"]), 1000, &mut r).unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_PERMISSION_UNSET);
        assert_eq!(plan.params[1], "group.donor");
    }

    #[test]
    fn parse_rejects_bad_node_group_and_shapes() {
        let mut r = resolver_user();
        assert!(parse(&args(&["user", "Ana", "permission", "set", "con espacios"]), 0, &mut r).is_err());
        assert!(parse(&args(&["user", "Ana", "check"]), 0, &mut r).is_err());
        assert!(parse(&args(&["group", "no válido!", "info"]), 0, &mut r).is_err());
        assert!(parse(&args(&["wat"]), 0, &mut r).is_err());
        assert!(parse(&args(&["group", "vip", "parent", "set", "donor"]), 0, &mut r).is_err());
        assert_eq!(parse(&args(&[]), 0, &mut r).unwrap(), Action::Help);
        assert_eq!(parse(&args(&["verbose", "off"]), 0, &mut r).unwrap(), Action::Verbose(Some(false)));
        assert!(parse(&args(&["verbose", "quizá"]), 0, &mut r).is_err());
    }

    #[test]
    fn check_verdict_exact_then_longest_wildcard() {
        let nodes = vec![
            ("app.*".to_string(), true),
            ("app.join".to_string(), false),
            ("*.secret".to_string(), true),
            ("*".to_string(), false),
        ];
        assert_eq!(check_verdict(&nodes, "app.join"), Some(false));
        assert_eq!(check_verdict(&nodes, "app.leave"), Some(true));
        assert_eq!(check_verdict(&nodes, "anything"), Some(false));
        assert_eq!(check_verdict(&nodes, "app"), Some(false), "prefix wildcard needs the dot");
    }

    #[test]
    fn split_contexts_extracts_server_world_and_sorts_rest() {
        let (server, world, json) =
            split_contexts(&[("gamemode".into(), "Survival".into()), ("server".into(), "Hub".into()), ("world".into(), "world".into())]);
        assert_eq!((server.as_str(), world.as_str(), json.as_str()), ("hub", "world", "{\"gamemode\":\"survival\"}"));
        let (s, w, j) = split_contexts(&[]);
        assert_eq!((s.as_str(), w.as_str(), j.as_str()), ("global", "global", "{}"));
        let (_, _, multiple) = split_contexts(&[
            ("mode".into(), "red".into()), ("mode".into(), "blue".into()), ("Mode".into(), "Red".into()),
        ]);
        assert_eq!(multiple, r#"{"mode":["blue","red"]}"#);
    }

    #[test]
    fn tree_and_info_render_from_synthetic_tables() {
        let mut groups = GroupTable::new();
        groups.insert("default".into(), vec![node("app.join", true, 0)]);
        groups.insert("vip".into(), vec![node("app.vipkit", true, 0), node("group.default", true, 0)]);
        let user = vec![node("group.vip", true, 0), node("app.temp", true, 10)];
        let ctx = Context::from("global");
        let resolved = resolve_with(&user, &groups, None, crate::resolve::PrimaryCalc::ParentsByWeight, &ctx, 100);
        let lines = user_tree_lines("Ana", &user, &groups, &resolved, &ctx, 100);
        let joined = lines.join("\n");
        assert!(joined.contains("grupo vip"), "{joined}");
        assert!(joined.contains("grupo default"), "{joined}");
        assert!(joined.contains("expirado"), "expired own node marked: {joined}");
        let info = user_info_lines("Ana", "uuid", &user, &resolved, &ctx, 100);
        assert!(info.iter().any(|l| l.contains("Grupo primario")), "{info:?}");
    }

    #[test]
    fn completions_are_depth_and_permission_aware() {
        let ctx = CompleteCtx {
            can_inspect: true,
            can_admin: false,
            can_verbose: false,
            online_names: vec!["Ana".into(), "Beto".into()],
            group_names: vec!["default".into(), "vip".into()],
            node_keys: vec!["app.join".into(), "app.leave".into()],
        };
        assert!(complete(&args(&[""]), &ctx).contains(&"user".to_string()));
        assert!(!complete(&args(&[""]), &ctx).contains(&"sync".to_string()), "no admin: no sync");
        assert_eq!(complete(&args(&["user", "A"]), &ctx), vec!["Ana".to_string()]);
        assert!(complete(&args(&["user", "Ana", "p"]), &ctx).is_empty(), "no admin: no permission completion");
        assert_eq!(complete(&args(&["check", "Ana", "app.j"]), &ctx), vec!["app.join".to_string()]);
        assert!(complete(&args(&["verbose", ""]), &ctx).is_empty());
        assert!(complete(&args(&["group", "vip", "d"]), &ctx).is_empty());
        assert!(complete(&args(&["user", "Ana", "parent", "add", ""]), &ctx).is_empty());
        let verbose = CompleteCtx { can_verbose: true, ..Default::default() };
        assert!(!Action::Verbose(Some(true)).requires_inspect());
        assert_eq!(complete(&args(&["verbose", ""]), &verbose), ["off", "on", "toggle"]);
        assert_eq!(complete(&args(&["v"]), &verbose), ["verbose"]);
        assert!(complete(&args(&["user", "Ana", ""]), &verbose).is_empty());
    }

    #[test]
    fn group_create_and_delete_tab_completion_depth() {
        let admin = CompleteCtx {
            can_inspect: true,
            can_admin: true,
            can_verbose: true,
            online_names: vec!["Ana".into()],
            group_names: vec!["default".into(), "vip".into(), "staff".into()],
            node_keys: Vec::new(),
        };
        // `/lp group <tab>` includes create & delete alongside group names for admins.
        assert_eq!(
            complete(&args(&["group", ""]), &admin),
            vec!["create", "default", "delete", "staff", "vip"]
        );
        // `/lp group delete <tab>` offers deletable groups (never `default`).
        assert_eq!(
            complete(&args(&["group", "delete", ""]), &admin),
            vec!["staff", "vip"]
        );
        assert!(complete(&args(&["group", "delete", "vip", ""]), &admin).is_empty());
        // `/lp group create <tab>` expects a new name -> empty suggestions.
        assert!(complete(&args(&["group", "create", ""]), &admin).is_empty());
        // `/lp group vip <tab>` offers holder subcommands without create/delete.
        assert_eq!(
            complete(&args(&["group", "vip", ""]), &admin),
            vec!["check", "info", "meta", "parent", "permission", "tree"]
        );

        // Inspect-only sender does not see create/delete at depth 1 or delete targets at depth 2.
        let inspect = CompleteCtx { can_admin: false, can_verbose: false, ..admin };
        assert_eq!(
            complete(&args(&["group", ""]), &inspect),
            vec!["default", "staff", "vip"]
        );
        assert!(complete(&args(&["group", "delete", ""]), &inspect).is_empty());
        assert!(complete(&args(&["group", "create", ""]), &inspect).is_empty());
    }

    #[test]
    fn offline_uuid_parent_set_sends_empty_username_param() {
        let offline_uuid = "123e4567-e89b-12d3-a456-426614174000";
        let mut r = |is_user: bool, raw: &str| {
            if is_user {
                Ok(Holder::User { uuid: raw.to_string(), name: None })
            } else {
                Ok(Holder::Group { name: normalize_group(raw) })
            }
        };
        let action = parse(&args(&["user", offline_uuid, "parent", "set", "vip"]), 0, &mut r).unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_PARENT_SET);
        assert_eq!(plan.params, vec![offline_uuid, "", "vip"]);
        assert!(plan.description.contains(offline_uuid), "label falls back to uuid: {}", plan.description);
    }

    #[test]
    fn pre_parse_gate_blocks_probing_before_holder_resolution() {
        let verbose_only = LpCaps { verbose: true, ..Default::default() };
        assert_eq!(verbose_only.pre_parse_gate(&args(&["verbose", "on"])), None);
        assert_eq!(verbose_only.pre_parse_gate(&args(&["info"])), None);
        assert_eq!(verbose_only.pre_parse_gate(&args(&["help"])), None);
        assert_eq!(verbose_only.pre_parse_gate(&args(&["user", "HiddenPlayer", "info"])), Some(LpGate::Inspect));
        assert_eq!(verbose_only.pre_parse_gate(&args(&["check", "HiddenPlayer", "app.play"])), Some(LpGate::Inspect));
        assert_eq!(verbose_only.pre_parse_gate(&args(&["group", "secret", "info"])), Some(LpGate::Inspect));
        assert_eq!(verbose_only.pre_parse_gate(&args(&["tree", "user", "HiddenPlayer"])), Some(LpGate::Inspect));
        assert_eq!(verbose_only.pre_parse_gate(&args(&["editor", "user", "HiddenPlayer"])), Some(LpGate::Admin));
        assert_eq!(verbose_only.pre_parse_gate(&args(&["group", "create", "x"])), Some(LpGate::Admin));

        let inspect_only = LpCaps { inspect: true, ..Default::default() };
        assert_eq!(inspect_only.pre_parse_gate(&args(&["user", "Ana", "info"])), None);
        assert_eq!(inspect_only.pre_parse_gate(&args(&["user", "Ana", "permission", "set", "app.x"])), Some(LpGate::Admin));
        assert_eq!(inspect_only.pre_parse_gate(&args(&["group", "delete", "vip"])), Some(LpGate::Admin));
        assert_eq!(inspect_only.pre_parse_gate(&args(&["editor", "user", "Ana"])), Some(LpGate::Admin));
        assert_eq!(inspect_only.pre_parse_gate(&args(&["verbose", "on"])), Some(LpGate::Verbose));
    }

    #[test]
    fn parent_set_plans_full_replace_not_primary_only() {
        let mut r = resolver_user();
        let action = parse(&args(&["user", "Ana", "parent", "set", "vip"]), 0, &mut r).unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_PARENT_SET);
        assert_eq!(
            plan.params,
            vec!["123e4567-e89b-12d3-a456-426614174000", "Ana", "vip"]
        );
        assert_eq!(plan.refresh_user.as_deref(), Some("123e4567-e89b-12d3-a456-426614174000"));
        assert!(parse(&args(&["user", "Ana", "parent", "set", "vip", "temp", "7d"]), 0, &mut r).is_err());
        let action = parse(&args(&["user", "Ana", "parent", "add", "vip", "server=hub"]), 0, &mut r).unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.params[3], "hub", "parent add keeps its server context: {:?}", plan.params);
    }

    #[test]
    fn editor_and_write_error_classification() {
        let mut r = resolver_user();
        assert_eq!(parse(&args(&["editor"]), 0, &mut r).unwrap(), Action::Editor(None));
        assert_eq!(
            parse(&args(&["editor", "group", "VIP"]), 0, &mut r).unwrap(),
            Action::Editor(Some(Holder::Group { name: "vip".into() }))
        );
        assert!(parse(&args(&["editor", "Ana"]), 0, &mut r).is_err());
        assert!(Action::Editor(None).requires_admin());
        assert_eq!(classify_write_error("server error: 1644 (45000): grupo en uso"), WriteOutcome::NotApplied);
        assert_eq!(classify_write_error("database unavailable"), WriteOutcome::NotApplied);
        assert_eq!(classify_write_error("query timed out"), WriteOutcome::Uncertain);
        assert_eq!(classify_write_error("query task ended unexpectedly"), WriteOutcome::Uncertain);
        assert_eq!(classify_write_error("statement failed"), WriteOutcome::Uncertain);
    }

    #[test]
    fn lp_gate_refuses_every_action_without_any_node() {
        // Regression (live smoke C13/P1): a sender with no perms.* node
        // must not get `info`/`help` (or any other subcommand) just
        // because those two need no narrower node — the root is hidden
        // from them, and typed execution obeys the same gate.
        let caps = LpCaps::default();
        let holder = Holder::Group { name: "default".into() };
        for action in [
            Action::Help,
            Action::Info,
            Action::Verbose(None),
            Action::Sync,
            Action::Editor(None),
            Action::GroupInfo(holder.clone()),
            Action::PermissionSet {
                holder,
                node: "app.join".into(),
                value: true,
                expiry: 0,
                contexts: Vec::new(),
            },
        ] {
            assert_eq!(caps.gate(&action), Some(LpGate::Root), "{action:?}");
        }
        assert!(!caps.root_allowed());
    }

    #[test]
    fn lp_gate_keeps_per_subcommand_classification() {
        let holder = Holder::Group { name: "default".into() };
        let inspect = LpCaps { inspect: true, ..Default::default() };
        assert_eq!(inspect.gate(&Action::Info), None);
        assert_eq!(inspect.gate(&Action::Help), None);
        assert_eq!(inspect.gate(&Action::GroupInfo(holder.clone())), None);
        assert_eq!(inspect.gate(&Action::Verbose(Some(true))), Some(LpGate::Verbose));
        assert_eq!(inspect.gate(&Action::Sync), Some(LpGate::Admin));

        let verbose = LpCaps { verbose: true, ..Default::default() };
        assert_eq!(verbose.gate(&Action::Verbose(None)), None);
        assert_eq!(verbose.gate(&Action::Info), None, "root-visible via perms.verbose");
        assert_eq!(verbose.gate(&Action::GroupInfo(holder.clone())), Some(LpGate::Inspect));
        assert_eq!(verbose.gate(&Action::Sync), Some(LpGate::Admin));

        // `perms.admin` alone satisfies inspect + verbose.
        let admin = LpCaps { admin: true, ..Default::default() };
        for action in [
            Action::Help,
            Action::Info,
            Action::Verbose(Some(false)),
            Action::Sync,
            Action::Editor(None),
            Action::GroupInfo(holder),
        ] {
            assert_eq!(admin.gate(&action), None, "{action:?}");
        }
    }

    #[test]
    fn lp_completion_matches_execution_root_gate() {
        // No node: root completion is empty (execution is Root-gated above).
        let none = CompleteCtx::default();
        assert!(complete(&args(&[""]), &none).is_empty());
        assert!(complete(&args(&["i"]), &none).is_empty());
        // All three nodes resolved (e.g. an operator through the declared
        // `op` defaults, with no explicit deny): every root subcommand.
        let op = CompleteCtx { can_inspect: true, can_admin: true, can_verbose: true, ..Default::default() };
        let subs = complete(&args(&[""]), &op);
        for sub in ["info", "help", "verbose", "sync", "editor", "user", "group", "check", "tree"] {
            assert!(subs.contains(&sub.to_string()), "{sub} in {subs:?}");
        }
    }

    #[test]
    fn canonical_statement_names_match_shipped_example() {
        let example = include_str!("../db-write-statements.example.toml");
        for (name, sql, _) in WRITE_STATEMENTS {
            assert!(example.contains(name), "example missing statement {name}");
            assert!(example.contains(sql), "example SQL drifted for {name}");
        }
    }

    #[test]
    fn meta_prefix_suffix_quoted_emoticons_and_minimessage_parse_and_plan() {
        let mut r = resolver_user();
        // Simulated whitespace-split quoted prefix with legacy codes, emoji, and trailing space.
        let action = parse(
            &args(&["user", "Ana", "meta", "setprefix", "100", "\"&6⭐", "[VIP]", "\""]),
            1000,
            &mut r,
        )
        .unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_META_SET);
        assert_eq!(
            plan.params,
            vec![
                "123e4567-e89b-12d3-a456-426614174000",
                "prefix.",
                "prefix.100.&6⭐ [VIP] ",
                "1",
                "global",
                "global",
                "0",
                "{}",
                "0",
            ]
        );
        assert_eq!(plan.refresh_user.as_deref(), Some("123e4567-e89b-12d3-a456-426614174000"));
        assert!(action.requires_admin() && action.is_write());

        // addprefix uses the existing user_permission_set statement and escapes MiniMessage `/` + `.`.
        let action = parse(
            &args(&[
                "user",
                "Ana",
                "meta",
                "addprefix",
                "120",
                "\"<gradient:#ff0000:#00ff00>✨v1.0</gradient>",
                "\"",
                "server=uhc",
            ]),
            1000,
            &mut r,
        )
        .unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_USER_PERMISSION_SET);
        assert_eq!(plan.params[1], r"prefix.120.<gradient:#ff0000:#00ff00>✨v1\.0<\/gradient> ");
        assert_eq!(plan.params[3], "uhc");

        // addtempsuffix uses existing group_permission_set with expiry.
        let action = parse(
            &args(&["group", "vip", "meta", "addtempsuffix", "50", "'", "🔥'", "2h"]),
            1000,
            &mut r,
        )
        .unwrap();
        let plan = build_write(&action).unwrap();
        assert_eq!(plan.statement, STMT_GROUP_PERMISSION_SET);
        assert_eq!(plan.params[0], "vip");
        assert_eq!(plan.params[1], "suffix.50. 🔥");
        assert_eq!(plan.params[5], (1000 + 7200).to_string());
        assert_eq!(plan.refresh_user, None);

        // Escaped quote inside double-quoted value and single-token quoted value.
        let action = parse(
            &args(&["user", "Ana", "meta", "setsuffix", "10", "\"\\\"👑\\\"\""]),
            1000,
            &mut r,
        )
        .unwrap();
        assert_eq!(build_write(&action).unwrap().params[2], "suffix.10.\"👑\"");

        // Reject unclosed quote, empty quotes, and non-integer priority.
        assert!(parse(&args(&["user", "Ana", "meta", "setprefix", "10", "\"&aopen"]), 0, &mut r).is_err());
        assert!(parse(&args(&["user", "Ana", "meta", "setprefix", "10", "\"\""]), 0, &mut r).is_err());
        assert!(parse(&args(&["user", "Ana", "meta", "setprefix", "abc", "x"]), 0, &mut r).is_err());
    }

    #[test]
    fn meta_remove_clear_and_kv_subcommands_plan_correctly() {
        let mut r = resolver_user();
        // removeprefix WITH text -> exact existing user_permission_unset.
        let rm_exact = parse(
            &args(&["user", "Ana", "meta", "removeprefix", "100", "\"&6⭐", "[VIP]", "\""]),
            0,
            &mut r,
        )
        .unwrap();
        let plan = build_write(&rm_exact).unwrap();
        assert_eq!(plan.statement, STMT_USER_PERMISSION_UNSET);
        assert_eq!(plan.params[1], "prefix.100.&6⭐ [VIP] ");

        // removeprefix WITHOUT text (even when followed by context!) -> atomic prefix-priority clear.
        let rm_prio = parse(&args(&["user", "Ana", "meta", "removeprefix", "100", "server=hub"]), 0, &mut r).unwrap();
        let plan = build_write(&rm_prio).unwrap();
        assert_eq!(plan.statement, STMT_USER_META_CLEAR);
        assert_eq!(plan.params[1], "prefix.100.");
        assert_eq!(plan.params[2], "hub");
        assert_eq!(plan.params[5], "0");

        // removetempsuffix -> only_temp = 1.
        let rm_temp = parse(&args(&["group", "vip", "meta", "removetempsuffix", "25"]), 0, &mut r).unwrap();
        let plan = build_write(&rm_temp).unwrap();
        assert_eq!(plan.statement, STMT_GROUP_META_CLEAR);
        assert_eq!(plan.params[1], "suffix.25.");
        assert_eq!(plan.params[5], "1");

        // clearprefixes / clearsuffixes / clear [scope].
        let cp = parse(&args(&["user", "Ana", "meta", "clearprefixes"]), 0, &mut r).unwrap();
        assert_eq!(build_write(&cp).unwrap().params[1], "prefix.");
        let cs = parse(&args(&["group", "vip", "meta", "clearsuffixes"]), 0, &mut r).unwrap();
        assert_eq!(build_write(&cs).unwrap().params[1], "suffix.");
        let ca = parse(&args(&["user", "Ana", "meta", "clear", "server=hub"]), 0, &mut r).unwrap();
        assert_eq!(build_write(&ca).unwrap().params[1], "ALL_META");
        assert_eq!(build_write(&ca).unwrap().params[2], "hub");
        let cm = parse(&args(&["user", "Ana", "meta", "clear", "meta"]), 0, &mut r).unwrap();
        assert_eq!(build_write(&cm).unwrap().params[1], "meta.");

        // meta set / settemp / unset / unsettemp with dotted key.
        let mset = parse(&args(&["user", "Ana", "meta", "set", "Team.Color", "\"#FF5500", "🔥\""]), 100, &mut r).unwrap();
        let plan = build_write(&mset).unwrap();
        assert_eq!(plan.statement, STMT_USER_META_SET);
        assert_eq!(plan.params[1], r"meta.team\.color.");
        assert_eq!(plan.params[2], r"meta.team\.color.#FF5500 🔥");
        assert_eq!(plan.params[8], "0");

        let mtemp = parse(&args(&["user", "Ana", "meta", "settemp", "badge", "😎", "30m"]), 100, &mut r).unwrap();
        let plan = build_write(&mtemp).unwrap();
        assert_eq!(plan.params[6], "1900");
        assert_eq!(plan.params[8], "1");
        assert!(parse(&args(&["user", "Ana", "meta", "settemp", "badge", "😎"]), 100, &mut r).is_err());

        let munset = parse(&args(&["group", "vip", "meta", "unsettemp", "badge"]), 100, &mut r).unwrap();
        let plan = build_write(&munset).unwrap();
        assert_eq!(plan.statement, STMT_GROUP_META_CLEAR);
        assert_eq!(plan.params[1], "meta.badge.");
        assert_eq!(plan.params[5], "1");
    }

    #[test]
    fn meta_gate_completion_info_and_persistence_roundtrip() {
        let inspect = LpCaps { inspect: true, ..Default::default() };
        assert_eq!(inspect.pre_parse_gate(&args(&["user", "Ana", "meta", "info"])), None);
        assert_eq!(inspect.pre_parse_gate(&args(&["group", "vip", "meta", "info"])), None);
        assert_eq!(inspect.pre_parse_gate(&args(&["user", "Ana", "meta", "setprefix", "10", "x"])), Some(LpGate::Admin));
        assert_eq!(inspect.pre_parse_gate(&args(&["group", "vip", "meta", "clear"])), Some(LpGate::Admin));
        let verbose_only = LpCaps { verbose: true, ..Default::default() };
        assert_eq!(verbose_only.pre_parse_gate(&args(&["user", "Ana", "meta", "info"])), Some(LpGate::Inspect));

        let admin_ctx = CompleteCtx {
            can_inspect: true,
            can_admin: true,
            online_names: vec!["Ana".into()],
            group_names: vec!["default".into(), "vip".into()],
            node_keys: vec![
                "prefix.100.&6vip".into(),
                "suffix.20.🔥".into(),
                "meta.badge.👑".into(),
                "app.join".into(),
            ],
            ..Default::default()
        };
        assert!(complete(&args(&["user", "Ana", "meta", ""]), &admin_ctx).contains(&"setprefix".to_string()));
        assert_eq!(complete(&args(&["user", "Ana", "meta", "unset", ""]), &admin_ctx), vec!["badge"]);
        assert_eq!(complete(&args(&["user", "Ana", "meta", "removeprefix", ""]), &admin_ctx), vec!["100"]);
        assert_eq!(complete(&args(&["group", "vip", "meta", "removesuffix", ""]), &admin_ctx), vec!["20"]);
        assert!(complete(&args(&["user", "Ana", "meta", "clear", ""]), &admin_ctx).contains(&"prefixes".to_string()));
        let inspect_ctx = CompleteCtx { can_admin: false, ..admin_ctx };
        assert_eq!(complete(&args(&["user", "Ana", "meta", ""]), &inspect_ctx), vec!["info"]);

        // Round-trip through SQL cell parser -> PermNode -> resolve_with -> meta_info_lines.
        use crate::load::{Cell, parse_groups, parse_user};
        let group_rows = vec![vec![
            Cell::Text("vip".into()),
            Cell::Text("prefix.100.&3[VIP] ".into()),
            Cell::Int(1),
            Cell::Text("global".into()),
            Cell::Text("global".into()),
            Cell::Int(0),
            Cell::Text("{}".into()),
        ]];
        let user_rows = vec![
            vec![
                Cell::Text("group.vip".into()),
                Cell::Int(1),
                Cell::Text("global".into()),
                Cell::Text("global".into()),
                Cell::Int(0),
                Cell::Text("{}".into()),
            ],
            vec![
                Cell::Text(r"prefix.100.&6⭐ <red>BOSS<\/red> ".into()),
                Cell::Int(1),
                Cell::Text("global".into()),
                Cell::Text("global".into()),
                Cell::Int(0),
                Cell::Text("{}".into()),
            ],
            vec![
                Cell::Text("suffix.50. 🔥".into()),
                Cell::Int(1),
                Cell::Text("global".into()),
                Cell::Text("global".into()),
                Cell::Int(0),
                Cell::Text("{}".into()),
            ],
            vec![
                Cell::Text(r"meta.tag\.emoji.👑".into()),
                Cell::Int(1),
                Cell::Text("global".into()),
                Cell::Text("global".into()),
                Cell::Int(0),
                Cell::Text("{}".into()),
            ],
        ];
        let groups = parse_groups(&group_rows);
        let parsed_user = parse_user(&user_rows);
        let ctx = Context::from("global");
        let resolved = resolve_with(&parsed_user, &groups, Some("vip"), crate::resolve::PrimaryCalc::ParentsByWeight, &ctx, 0);
        // Equal priority 100: user overrides group, preserving emoticons & MiniMessage tags.
        assert_eq!(resolved.prefix.as_deref(), Some("&6⭐ <red>BOSS</red> "));
        assert_eq!(resolved.suffix.as_deref(), Some(" 🔥"));
        let info = meta_info_lines(
            "Ana",
            &parsed_user,
            resolved.prefix.as_deref(),
            resolved.suffix.as_deref(),
            0,
        )
        .join("\n");
        assert!(info.contains("Prefijo efectivo: &6⭐ <red>BOSS</red> "), "{info}");
        assert!(info.contains("Sufijo efectivo:  🔥"), "{info}");
        assert!(info.contains("tag.emoji = 👑"), "{info}");
    }
}
