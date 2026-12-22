//! Permission resolution over SQL rows for `perms`.
//!
//! Shares the `luckperms_*` SQL schema so players resolve consistently with
//! existing permission databases:
//!
//! - **Node deduplication & ordering**: A holder keeps nodes grouped by context
//!   set, ordered by context specificity descending, then within one set by node
//!   precedence (temporary nodes first, sooner expiry first, key ascending, false
//!   before true). Nodes sharing `(key, contexts, has_expiry)` deduplicate in
//!   SQL `ORDER BY id` order so the most recently added row wins.
//! - **Permissions**: Holders are traversed in inheritance order; within each
//!   holder's sorted nodes, the first verdict per lowercase key wins.
//! - **Inheritance**: A holder's parents are its active `group.<name>` nodes
//!   with value `true` whose contexts hold, in node order, de-duplicated, then
//!   stably sorted by weight descending (and, for a user, primary group first).
//!   The walk is depth-first pre-order with per-holder parent sorting.
//! - **Weight**: The highest unexpired `weight.<n>` of a group, evaluated
//!   non-contextually across any context and value.
//! - **Prefix and suffix**: Walked in traversal order; once a meta key is seen
//!   (even with value `false`, which blocks later occurrences), the highest
//!   priority wins with the first offer kept on a tie.
//! - **Contexts**: A node applies when unexpired and its context set is
//!   satisfied (at least one matching value per context key); an unsatisfied
//!   node neither grants nor denies.
//!
//! The output is the flat node list the host stores (`perms.set-player-perms`);
//! wildcard lookup (`a.b.*` → `a.*` → `*`) happens on the host. Pure functions
//! with no host calls, so `cargo test -p perms` runs natively.

use std::cmp::{Ordering, Reverse};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

/// The contexts a node is scoped to, parsed once when its row is loaded: the `server` and `world` columns (empty or
/// `global` means none) plus every pair of the JSON `contexts` column (`key: "value"` or `key: ["v1", "v2"]`;
/// numbers and booleans count as their string form; JSON `null`, `{}` and an empty column are the empty set).
/// Keys and values are lowercase. Malformed JSON, or an object/`null` inside a value, yields a set that never holds
/// (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct ContextSet {
    /// Sorted by (key, value) for deterministic specificity comparison.
    pairs: Vec<(String, String)>,
    invalid: bool,
    /// Specificity rank: (non-empty, has a `server` key, has a `world` key, pair count).
    rank: (bool, bool, bool, usize),
}

impl ContextSet {
    pub fn parse(server: &str, world: &str, contexts: &str) -> Self {
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut invalid = false;
        if !(server.is_empty() || server.eq_ignore_ascii_case("global")) {
            pairs.push(("server".into(), server.to_ascii_lowercase()));
        }
        if !(world.is_empty() || world.eq_ignore_ascii_case("global")) {
            pairs.push(("world".into(), world.to_ascii_lowercase()));
        }
        let t = contexts.trim();
        if !t.is_empty() {
            match serde_json::from_str::<serde_json::Value>(t) {
                Ok(serde_json::Value::Null) => {}
                Ok(serde_json::Value::Object(map)) => {
                    for (key, value) in &map {
                        let key = key.to_ascii_lowercase();
                        let values: Vec<&serde_json::Value> = match value {
                            serde_json::Value::Array(a) => a.iter().collect(),
                            v => vec![v],
                        };
                        for v in values {
                            let text = match v {
                                serde_json::Value::String(s) => Some(s.clone()),
                                serde_json::Value::Number(n) => Some(n.to_string()),
                                serde_json::Value::Bool(b) => Some(b.to_string()),
                                _ => None,
                            };
                            match text {
                                Some(s) => pairs.push((key.clone(), s.to_ascii_lowercase())),
                                None => invalid = true,
                            }
                        }
                    }
                }
                _ => invalid = true,
            }
        }
        pairs.sort();
        pairs.dedup();
        let has = |k: &str| pairs.iter().any(|(key, _)| key == k);
        let rank = (!pairs.is_empty(), has("server"), has("world"), pairs.len());
        ContextSet { pairs, invalid, rank }
    }

    /// The parsed `(key, value)` pairs, sorted; empty for a global node.
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Whether the contexts column was malformed (the set never holds).
    pub fn is_invalid(&self) -> bool {
        self.invalid
    }

    /// At least one value per key matches the player's context; a key the host cannot supply does not hold.
    pub fn holds(&self, ctx: &Context) -> bool {
        if self.invalid {
            return false;
        }
        // `pairs` is sorted, so the values of one key are adjacent.
        self.pairs.chunk_by(|a, b| a.0 == b.0).all(|values| {
            ctx.value_of(&values[0].0).is_some_and(|have| values.iter().any(|(_, v)| have.eq_ignore_ascii_case(v)))
        })
    }

    /// Descending specificity order: sets with any context first, then one with a `server` key,
    /// then a `world` key, then the larger set, then the set whose sorted entries (key, then value,
    /// UTF-16 code unit order) are greater.
    fn cmp_descending(&self, other: &ContextSet) -> Ordering {
        other.rank.cmp(&self.rank).then_with(|| {
            for (a, b) in other.pairs.iter().zip(&self.pairs) {
                let order = cmp_utf16(&a.0, &b.0).then_with(|| cmp_utf16(&a.1, &b.1));
                if order != Ordering::Equal {
                    return order;
                }
            }
            Ordering::Equal
        })
    }
}

/// What a node's key names, parsed once when its row is loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NodeKind {
    Permission,
    /// `group.<name>` (an `InheritanceNode`), the group name normalized.
    Group(String),
    /// `weight.<n>` (a `WeightNode`).
    Weight(i32),
    /// `prefix.<priority>.<text>` (a `PrefixNode`).
    Prefix(i32, String),
    /// `suffix.<priority>.<text>` (a `SuffixNode`).
    Suffix(i32, String),
    /// `meta.<key>.<value>` (a `MetaNode`).
    Meta(String, String),
}

/// One `luckperms_user_permissions` or `luckperms_group_permissions` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermNode {
    pub permission: String,
    pub value: bool,
    pub expiry: i64,
    pub set: ContextSet,
    kind: NodeKind,
    /// The node key: the permission as stored, or for a prefix or suffix the canonical `prefix.<priority>.<text>`.
    key: String,
    /// `key` lowercased, used for permission deduplication.
    lkey: String,
}

impl PermNode {
    pub fn new(permission: String, value: bool, server: &str, world: &str, expiry: i64, contexts: &str) -> Self {
        let lower = permission.to_ascii_lowercase();
        let kind = if let Some(group) = lower.strip_prefix("group.").filter(|g| !g.is_empty()) {
            NodeKind::Group(normalize_group(group))
        } else if let Some(weight) = parse_weight(&lower) {
            NodeKind::Weight(weight)
        } else if let Some((priority, text)) = parse_meta(&permission, "prefix.") {
            NodeKind::Prefix(priority, text)
        } else if let Some((priority, text)) = parse_meta(&permission, "suffix.") {
            NodeKind::Suffix(priority, text)
        } else if let Some((key, value)) = parse_meta_kv(&permission) {
            NodeKind::Meta(key, value)
        } else {
            NodeKind::Permission
        };
        // Build canonical keys from parsed fields so `group.VIP`/`group.vip`, `weight.05`/`weight.5`,
        // and escaped/unescaped prefix/suffix/meta forms deduplicate.
        let key = match &kind {
            NodeKind::Group(name) => format!("group.{name}"),
            NodeKind::Weight(weight) => format!("weight.{weight}"),
            NodeKind::Prefix(priority, text) => format!("prefix.{priority}.{}", escape_meta(text)),
            NodeKind::Suffix(priority, text) => format!("suffix.{priority}.{}", escape_meta(text)),
            NodeKind::Meta(key, value) => format!("meta.{}.{}", escape_meta(key), escape_meta(value)),
            NodeKind::Permission => permission.clone(),
        };
        let lkey = key.to_ascii_lowercase();
        PermNode { permission, value, expiry, set: ContextSet::parse(server, world, contexts), kind, key, lkey }
    }

    /// Whether the node has not expired (`0` never expires).
    pub fn live(&self, now: i64) -> bool {
        self.expiry == 0 || self.expiry > now
    }

    /// The canonical node key (group names normalized, meta escaped), as resolved into snapshots.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The inheritance target when this node is a `group.<name>` node.
    pub fn group_target(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Group(name) => Some(name),
            _ => None,
        }
    }

    /// The `(priority, text)` pair when this node is a `prefix.<priority>.<text>` node.
    pub fn prefix_entry(&self) -> Option<(i32, &str)> {
        match &self.kind {
            NodeKind::Prefix(priority, text) => Some((*priority, text)),
            _ => None,
        }
    }

    /// The `(priority, text)` pair when this node is a `suffix.<priority>.<text>` node.
    pub fn suffix_entry(&self) -> Option<(i32, &str)> {
        match &self.kind {
            NodeKind::Suffix(priority, text) => Some((*priority, text)),
            _ => None,
        }
    }

    /// The `(key, value)` pair when this node is a `meta.<key>.<value>` node.
    pub fn meta_entry(&self) -> Option<(&str, &str)> {
        match &self.kind {
            NodeKind::Meta(key, value) => Some((key, value)),
            _ => None,
        }
    }

    /// Whether this node's context set holds in `ctx`.
    pub fn holds_in(&self, ctx: &Context) -> bool {
        self.set.holds(ctx)
    }
}

/// `luckperms_group_permissions` keyed by normalized (lowercase) group name.
pub type GroupTable = HashMap<String, Vec<PermNode>>;

/// One player's resolved permissions in one server context.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Resolved {
    /// Every applying node with its verdict, lowercase keys, sorted so equal
    /// resolutions compare equal (the loader's change check relies on it).
    pub nodes: Vec<(String, bool)>,
    pub primary_group: String,
    /// Highest-priority `prefix.<n>.<text>` text.
    pub prefix: Option<String>,
    /// Highest-priority `suffix.<n>.<text>` text.
    pub suffix: Option<String>,
    /// Highest `weight.<n>` across the applying groups.
    pub weight: i32,
}

/// The context set a player's nodes are matched against: the server context from
/// the config plus the player's current `world`, `dimension-type` and `gamemode`. An empty value is
/// unknown: no node that names it applies.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Context {
    pub server: String,
    pub world: String,
    pub dimension_type: String,
    pub gamemode: String,
}

impl Context {
    /// The values the player holds for one context key (lowercase key).
    fn value_of(&self, key: &str) -> Option<&str> {
        let v = match key {
            "server" => &self.server,
            "world" => &self.world,
            "dimension-type" => &self.dimension_type,
            "gamemode" => &self.gamemode,
            _ => return None,
        };
        if v.is_empty() { None } else { Some(v.as_str()) }
    }
}

/// A bare server context (no world, dimension or gamemode known).
impl From<&str> for Context {
    fn from(server: &str) -> Self {
        Context { server: server.to_string(), ..Context::default() }
    }
}

impl From<&Context> for Context {
    fn from(ctx: &Context) -> Self {
        ctx.clone()
    }
}

/// Map a dimension type id to its `dimension-type` context value (`normal`, `nether`, `the_end`).
pub fn dimension_kind(dimension_type: &str) -> &'static str {
    match dimension_type {
        "minecraft:the_nether" => "nether",
        "minecraft:the_end" => "the_end",
        _ => "normal",
    }
}

/// Compare strings by UTF-16 code unit for deterministic key ordering across surrogate pairs.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Descending node precedence within one context set: temporary nodes first, sooner expiry first,
/// then key ascending (UTF-16 order, case-sensitive), then false before true.
fn cmp_nodes(a: &PermNode, b: &PermNode) -> Ordering {
    (b.expiry != 0)
        .cmp(&(a.expiry != 0))
        .then_with(|| if a.expiry != 0 && b.expiry != 0 { a.expiry.cmp(&b.expiry) } else { Ordering::Equal })
        .then_with(|| cmp_utf16(&a.key, &b.key))
        .then_with(|| a.value.cmp(&b.value))
}

/// Deduplicate rows by `(key, context_set, has_expiry)`, keeping the last loaded row.
fn distinct<'a>(rows: impl Iterator<Item = &'a PermNode>) -> Vec<&'a PermNode> {
    let mut at: HashMap<(&'a str, &'a ContextSet, bool), usize> = HashMap::new();
    let mut kept: Vec<&'a PermNode> = Vec::new();
    for row in rows {
        match at.entry((row.key.as_str(), &row.set, row.expiry != 0)) {
            Entry::Occupied(e) => kept[*e.get()] = row,
            Entry::Vacant(e) => {
                e.insert(kept.len());
                kept.push(row);
            }
        }
    }
    kept
}

/// One holder's applying nodes in resolution order: distinct unexpired nodes whose contexts hold,
/// sorted by context specificity descending, then [`cmp_nodes`].
fn holder_nodes<'a>(rows: impl Iterator<Item = &'a PermNode>, ctx: &Context, now: i64) -> Vec<&'a PermNode> {
    let mut nodes = distinct(rows);
    nodes.retain(|n| n.live(now) && n.set.holds(ctx));
    nodes.sort_by(|a, b| a.set.cmp_descending(&b.set).then_with(|| cmp_nodes(a, b)));
    nodes
}

/// Effective own nodes of one group (without inheritance) in `ctx` at `now`:
/// applies the same latest-row deduplication, expiry check, context filter, and
/// specificity/precedence ordering as [`resolve_with`].
pub fn resolve_group_own_nodes(rows: &[PermNode], ctx: &Context, now: i64) -> Vec<(String, bool)> {
    let ordered = holder_nodes(rows.iter(), ctx, now);
    let mut map: HashMap<&str, bool> = HashMap::new();
    for node in ordered {
        map.entry(node.lkey.as_str()).or_insert(node.value);
    }
    let mut out: Vec<(String, bool)> = map.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    out.sort();
    out
}

/// How a user's primary group is calculated (`primary-group-calculation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PrimaryCalc {
    /// `Stored`: the value stored against the user (also the fallback for unknown settings).
    Stored,
    /// `ParentsByWeight`: the heaviest of the user's own applying inheritance nodes (default).
    #[default]
    ParentsByWeight,
    /// `AllParentsByWeight`: the heaviest group across the whole inheritance traversal.
    AllParentsByWeight,
}

impl PrimaryCalc {
    /// Parse `primary-group-calculation`; an unknown value defaults to `Stored`.
    pub fn parse(value: &str) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "parents-by-weight" => PrimaryCalc::ParentsByWeight,
            "all-parents-by-weight" => PrimaryCalc::AllParentsByWeight,
            _ => PrimaryCalc::Stored,
        }
    }
}

/// Settle a user's stored primary group before expiry filtering (so expired temporary groups
/// still count as memberships). Returns the settled primary group and whether to synthesize
/// a global permanent `group.default` node.
///
/// - The primary group itself is not an inheritance node; it orders ties in parent sorting.
/// - Under `Stored` calculation: if the stored primary is not among the user's global true
///   inheritance nodes, it is repaired to the first of those in node order.
/// - A user with no stored primary or no global group at all gets `default` and a global
///   `group.default` node.
fn settle_primary(user_rows: &[PermNode], stored: Option<&str>, calc: PrimaryCalc) -> (String, bool) {
    let mut globals: Vec<&PermNode> = distinct(user_rows.iter())
        .into_iter()
        .filter(|n| n.value && !n.set.invalid && n.set.pairs.is_empty())
        .filter(|n| matches!(n.kind, NodeKind::Group(_)))
        .collect();
    globals.sort_by(|a, b| cmp_nodes(a, b));
    let global_name = |n: &PermNode| match &n.kind {
        NodeKind::Group(name) => name.clone(),
        _ => unreachable!("filtered to group nodes"),
    };
    let mut stored: Option<String> = stored.map(normalize_group);
    if calc == PrimaryCalc::Stored {
        let member = stored.as_deref().is_some_and(|primary| globals.iter().any(|n| global_name(n) == primary));
        if !member {
            if let Some(first) = globals.first() {
                stored = Some(global_name(first));
            }
        }
    }
    match stored {
        Some(primary) if !globals.is_empty() => (primary, false),
        _ => (normalize_group("default"), true),
    }
}

/// Resolve one player's nodes with a stored primary group and the `stored` calculation. See [`resolve_with`].
#[cfg(test)]
pub fn resolve(
    user_rows: &[PermNode],
    groups: &GroupTable,
    primary_group: &str,
    ctx: impl Into<Context>,
    now: i64,
) -> Resolved {
    resolve_with(user_rows, groups, Some(primary_group), PrimaryCalc::Stored, ctx, now)
}

/// Resolve one player's nodes. `now` is unix seconds; expiry `0` never expires. `stored_primary` is the
/// `luckperms_players.primary_group` value, `None` when the player has no row.
///
/// A node whose contexts do not hold in `ctx` neither grants nor denies; one whose contexts hold does,
/// like any global node. The player inherits what its own `group.<name>` nodes name, plus `default`
/// only where [`settle_primary`] adds it.
///
/// The settled primary group orders equal-weight parents. The published `primary_group` follows `calc`:
/// the stored value; the heaviest of the user's own applying inheritance nodes (`ParentsByWeight`, first
/// on tie); or the heaviest group of the whole traversal (`AllParentsByWeight`), falling back to stored.
pub fn resolve_with(
    user_rows: &[PermNode],
    groups: &GroupTable,
    stored_primary: Option<&str>,
    calc: PrimaryCalc,
    ctx: impl Into<Context>,
    now: i64,
) -> Resolved {
    let ctx: Context = ctx.into();
    let ctx = &ctx;
    let (primary_group, give_default) = settle_primary(user_rows, stored_primary, calc);
    let given = give_default.then(|| PermNode::new("group.default".into(), true, "global", "global", 0, "{}"));
    let user_nodes = holder_nodes(user_rows.iter().chain(given.iter()), ctx, now);
    let mut weight_cache: HashMap<String, i32> = HashMap::new();
    let walk = inherit_groups(&user_nodes, groups, &primary_group, ctx, now, &mut weight_cache);
    let published = match calc {
        PrimaryCalc::Stored => primary_group.clone(),
        PrimaryCalc::ParentsByWeight => {
            let mut best: Option<(String, i32)> = None;
            for name in own_groups(&user_nodes, groups) {
                let weight = cached_group_weight(&mut weight_cache, groups, &name, now);
                if best.as_ref().is_none_or(|(_, w)| weight > *w) {
                    best = Some((name, weight));
                }
            }
            best.map_or_else(|| primary_group.clone(), |(name, _)| name)
        }
        PrimaryCalc::AllParentsByWeight => {
            let mut order: Vec<&str> = walk.iter().map(|(name, _)| name.as_str()).collect();
            order.sort_by_cached_key(|name| {
                (Reverse(cached_group_weight(&mut weight_cache, groups, name, now)), *name != primary_group)
            });
            order.first().map_or_else(|| primary_group.clone(), |name| name.to_string())
        }
    };

    let weight = walk
        .iter()
        .map(|(name, _)| cached_group_weight(&mut weight_cache, groups, name, now))
        .max()
        .unwrap_or(0);

    let mut nodes: HashMap<&str, bool> = HashMap::new();
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut best_prefix = MetaPick::default();
    let mut best_suffix = MetaPick::default();
    // Walk the player first, then every inherited group in traversal order.
    for holder in std::iter::once(&user_nodes).chain(walk.iter().map(|(_, nodes)| nodes)) {
        for node in holder {
            // First verdict per lowercase key wins.
            nodes.entry(node.lkey.as_str()).or_insert(node.value);
            // Record meta key before dropping false nodes so a false copy cancels later offers.
            let (pick, priority, text) = match &node.kind {
                NodeKind::Prefix(priority, text) => (&mut best_prefix, *priority, text),
                NodeKind::Suffix(priority, text) => (&mut best_suffix, *priority, text),
                _ => continue,
            };
            if seen_keys.insert(node.key.as_str()) && node.value {
                pick.offer(priority, text);
            }
        }
    }

    let mut nodes: Vec<(String, bool)> = nodes.into_iter().map(|(key, value)| (key.to_string(), value)).collect();
    nodes.sort();
    Resolved {
        nodes,
        primary_group: published,
        prefix: best_prefix.into_text(),
        suffix: best_suffix.into_text(),
        weight,
    }
}

impl Resolved {
    /// The stored verdict of one exact lowercase node (no wildcard walk).
    pub fn get(&self, node: &str) -> Option<bool> {
        self.nodes
            .binary_search_by(|(key, _)| key.as_str().cmp(node))
            .ok()
            .map(|i| self.nodes[i].1)
    }
}

/// Lowercase group name; an empty name is the `default` group.
pub fn normalize_group(name: &str) -> String {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() { "default".into() } else { n }
}

/// Whether the group is loaded: it is in `luckperms_groups`, or it is `default`.
/// A user node naming any other group is dangling and skipped during traversal.
fn is_loaded(groups: &GroupTable, name: &str) -> bool {
    name == "default" || groups.contains_key(name)
}

/// The loaded groups of a holder's applying inheritance nodes with value true, in node order,
/// de-duplicated by first occurrence.
fn own_groups(nodes: &[&PermNode], groups: &GroupTable) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for node in nodes {
        if let (NodeKind::Group(name), true) = (&node.kind, node.value) {
            if is_loaded(groups, name) && !names.contains(name) {
                names.push(name.clone());
            }
        }
    }
    names
}

/// A holder's direct parents in resolution order: applying inheritance nodes with value `true`,
/// in node order, de-duplicated by first occurrence, then stably sorted by weight descending
/// (missing weight = 0) and, for a user, primary group first.
///
/// [`distinct`] has already resolved duplicate rows so a newer `false` node cancels an older `true` one.
fn parents(
    nodes: &[&PermNode],
    primary: Option<&str>,
    groups: &GroupTable,
    now: i64,
    weight_cache: &mut HashMap<String, i32>,
) -> Vec<String> {
    let mut names = own_groups(nodes, groups);
    names.sort_by_cached_key(|n| {
        let weight = cached_group_weight(weight_cache, groups, n, now);
        (Reverse(weight), primary != Some(n.as_str()))
    });
    names
}

/// Inherited groups with their applying nodes in depth-first pre-order: each group is visited before
/// its own parents, parents are ordered per holder (see [`parents`]), and a group reached twice keeps
/// its first position.
fn inherit_groups<'a>(
    user_nodes: &[&PermNode],
    groups: &'a GroupTable,
    primary_group: &str,
    ctx: &Context,
    now: i64,
    weight_cache: &mut HashMap<String, i32>,
) -> Vec<(String, Vec<&'a PermNode>)> {
    fn visit<'a>(
        name: String,
        groups: &'a GroupTable,
        ctx: &Context,
        now: i64,
        weight_cache: &mut HashMap<String, i32>,
        seen: &mut HashSet<String>,
        walk: &mut Vec<(String, Vec<&'a PermNode>)>,
    ) {
        if !seen.insert(name.clone()) {
            return;
        }
        let rows = groups.get(&name).map(Vec::as_slice).unwrap_or(&[]);
        let nodes = holder_nodes(rows.iter(), ctx, now);
        let next = parents(&nodes, None, groups, now, weight_cache);
        walk.push((name, nodes));
        for parent in next {
            visit(parent, groups, ctx, now, weight_cache, seen, walk);
        }
    }
    let mut seen = HashSet::new();
    let mut walk = Vec::new();
    for parent in parents(user_nodes, Some(primary_group), groups, now, weight_cache) {
        visit(parent, groups, ctx, now, weight_cache, &mut seen, &mut walk);
    }
    walk
}

/// Look up or compute a group's weight once per resolution pass.
fn cached_group_weight(cache: &mut HashMap<String, i32>, groups: &GroupTable, name: &str, now: i64) -> i32 {
    if let Some(&weight) = cache.get(name) {
        return weight;
    }
    let weight = group_weight(groups.get(name).map(Vec::as_slice).unwrap_or(&[]), now);
    cache.insert(name.to_string(), weight);
    weight
}

/// The highest `weight.<n>` among the group's unexpired weight nodes, regardless of context or value (default 0).
fn group_weight(rows: &[PermNode], now: i64) -> i32 {
    // Only weight nodes can collide on a `weight.<n>` key in `distinct`, so pre-filtering
    // avoids hashing all non-weight permission rows.
    distinct(rows.iter().filter(|n| matches!(n.kind, NodeKind::Weight(_))))
        .into_iter()
        .filter(|n| n.live(now))
        .filter_map(|n| match n.kind {
            NodeKind::Weight(weight) => Some(weight),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

fn parse_weight(lowercase_permission: &str) -> Option<i32> {
    lowercase_permission.strip_prefix("weight.").and_then(|rest| rest.parse().ok())
}

/// Unescape `\.`, `\/`, and `\$` sequences in stored prefix/suffix node text.
fn unescape_meta(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                if matches!(next, '.' | '/' | '$') {
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// Effective own prefix and suffix of one group (without inheritance) in `ctx` at `now`.
pub fn resolve_group_own_affixes(rows: &[PermNode], ctx: &Context, now: i64) -> (Option<String>, Option<String>) {
    let ordered = holder_nodes(rows.iter(), ctx, now);
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut best_prefix = MetaPick::default();
    let mut best_suffix = MetaPick::default();
    for node in ordered {
        let (pick, priority, text) = match &node.kind {
            NodeKind::Prefix(priority, text) => (&mut best_prefix, *priority, text),
            NodeKind::Suffix(priority, text) => (&mut best_suffix, *priority, text),
            _ => continue,
        };
        if seen_keys.insert(node.key.as_str()) && node.value {
            pick.offer(priority, text);
        }
    }
    (best_prefix.into_text(), best_suffix.into_text())
}

/// Escape `.`, `/`, and `$` for canonical prefix/suffix/meta node keys.
pub(crate) fn escape_meta(text: &str) -> String {
    if !text.contains(['.', '/', '$']) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 4);
    for c in text.chars() {
        if matches!(c, '.' | '/' | '$') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `<marker><priority>.<text>`: case-insensitive marker; unescapes `\.`, `\/`, `\$` in text.
fn parse_meta(permission: &str, marker: &str) -> Option<(i32, String)> {
    if !permission.to_ascii_lowercase().starts_with(marker) {
        return None;
    }
    let rest = &permission[marker.len()..];
    let dot = rest.find('.')?;
    let priority: i32 = rest[..dot].parse().ok()?;
    let text = unescape_meta(&rest[dot + 1..]);
    if text.is_empty() { None } else { Some((priority, text)) }
}

/// `meta.<key>.<value>`: case-insensitive marker; splits at the first unescaped `.`, lowercases
/// the unescaped key, and unescapes `\.`, `\/`, `\$` in both key and value.
fn parse_meta_kv(permission: &str) -> Option<(String, String)> {
    const MARKER: &str = "meta.";
    if !permission.to_ascii_lowercase().starts_with(MARKER) {
        return None;
    }
    let rest = &permission[MARKER.len()..];
    let mut escaped = false;
    let mut dot = None;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '.' {
            dot = Some(idx);
            break;
        }
    }
    let dot = dot?;
    let key = unescape_meta(&rest[..dot]).to_ascii_lowercase();
    let value = unescape_meta(&rest[dot + 1..]);
    if key.is_empty() || value.is_empty() {
        None
    } else {
        Some((key, value))
    }
}

/// Highest-priority selector: strictly greater priority replaces current, preserving first on ties.
#[derive(Default)]
struct MetaPick(Option<(i32, String)>);

impl MetaPick {
    fn offer(&mut self, priority: i32, text: &str) {
        if self.0.as_ref().is_none_or(|(current, _)| priority > *current) {
            self.0 = Some((priority, text.to_string()));
        }
    }

    fn into_text(self) -> Option<String> {
        self.0.map(|(_, text)| text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(perm: &str, value: bool) -> PermNode {
        PermNode::new(perm.into(), value, "global", "global", 0, "{}")
    }

    fn n_at(perm: &str, value: bool, server: &str, world: &str, expiry: i64, contexts: &str) -> PermNode {
        PermNode::new(perm.into(), value, server, world, expiry, contexts)
    }

    fn groups(entries: &[(&str, Vec<PermNode>)]) -> GroupTable {
        entries.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()
    }

    #[test]
    fn inheritance_walks_group_nodes_and_default() {
        let user = vec![n("group.staff", true)];
        let g = groups(&[
            ("default", vec![n("meetups.vote", true), n("weight.1", true)]),
            ("staff", vec![n("meetups.staff", true), n("group.default", true), n("weight.10", true)]),
        ]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.get("meetups.staff"), Some(true));
        assert_eq!(r.get("meetups.vote"), Some(true));
        assert_eq!(r.get("meetups.host"), None);
        assert_eq!(r.weight, 10);
        assert_eq!(r.primary_group, "staff", "`default` is not a member, so the primary is repaired to the first global group");
    }

    #[test]
    fn the_primary_group_is_not_a_node_but_a_member_primary_is_kept() {
        let g = groups(&[("mod", vec![n("meetups.staff", true), n("weight.5", true)])]);
        let r = resolve(&[n("group.mod", true)], &g, "mod", "meetups", 0);
        assert_eq!(r.get("meetups.staff"), Some(true));
        assert_eq!(r.primary_group, "mod");
        assert_eq!(r.weight, 5);
        assert_eq!(resolve(&[], &g, "mod", "meetups", 0).get("meetups.staff"), None, "no group.mod row, so not inherited");
    }

    #[test]
    fn cycles_do_not_loop() {
        let user = vec![n("group.a", true)];
        let g = groups(&[
            ("a", vec![n("group.b", true), n("a.only", true)]),
            ("b", vec![n("group.a", true), n("b.only", true)]),
        ]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.get("a.only"), Some(true));
        assert_eq!(r.get("b.only"), Some(true));
    }

    /// Only positive inheritance nodes grant inheritance; a false group node remains a
    /// denied permission node without inheriting the target group.
    #[test]
    fn negated_group_nodes_do_not_grant_inheritance() {
        let user = vec![n("group.staff", false), n("group.parent", true)];
        let g = groups(&[
            ("staff", vec![n("staff.only", true)]),
            ("parent", vec![n("parent.only", true), n("group.child", false)]),
            ("child", vec![n("child.only", true)]),
        ]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.get("group.staff"), Some(false), "the denial itself is preserved");
        assert_eq!(r.get("group.parent"), Some(true));
        assert_eq!(r.get("parent.only"), Some(true), "the positive parent still applies");
        assert_eq!(r.get("staff.only"), None, "a negated user group node granted staff");
        assert_eq!(r.get("child.only"), None, "a negated inherited group node granted child");
    }

    #[test]
    fn expired_nodes_are_skipped_and_future_or_forever_apply() {
        let user = vec![
            n_at("live.forever", true, "global", "global", 0, "{}"),
            n_at("live.future", true, "global", "global", 100, "{}"),
            n_at("live.past", true, "global", "global", 50, "{}"),
        ];
        let r = resolve(&user, &GroupTable::new(), "default", "meetups", 75);
        assert_eq!(r.get("live.forever"), Some(true));
        assert_eq!(r.get("live.future"), Some(true));
        assert_eq!(r.get("live.past"), None);
    }

    #[test]
    fn server_context_must_match_or_be_global() {
        let user = vec![
            n_at("meetups.staff", true, "meetups", "global", 0, "{}"),
            n_at("uhc.staff", true, "uhc", "global", 0, "{}"),
            n_at("everywhere", true, "global", "global", 0, "{}"),
        ];
        let r = resolve(&user, &GroupTable::new(), "default", "meetups", 0);
        assert_eq!(r.get("meetups.staff"), Some(true));
        assert_eq!(r.get("uhc.staff"), None);
        assert_eq!(r.get("everywhere"), Some(true));
    }

    #[test]
    fn a_world_or_context_node_does_not_apply_without_that_context() {
        let user = vec![
            n_at("ok", true, "global", "global", 0, "{}"),
            n_at("nether", true, "global", "world_nether", 0, "{}"),
            n_at("ctx", true, "global", "global", 0, r#"{"server":["proxy"]}"#),
            n_at("blankctx", true, "global", "global", 0, ""),
            n_at("badjson", true, "global", "global", 0, "not json"),
            n_at("unknownkey", true, "global", "global", 0, r#"{"region":"spawn"}"#),
        ];
        let r = resolve(&user, &GroupTable::new(), "default", "meetups", 0);
        assert_eq!(r.get("ok"), Some(true));
        assert_eq!(r.get("nether"), None);
        assert_eq!(r.get("ctx"), None);
        assert_eq!(r.get("blankctx"), Some(true));
        assert_eq!(r.get("badjson"), None);
        assert_eq!(r.get("unknownkey"), None);
    }

    fn in_world(world: &str, dimension_type: &str, gamemode: &str) -> Context {
        Context {
            server: "meetups".into(),
            world: world.into(),
            dimension_type: dimension_type.into(),
            gamemode: gamemode.into(),
        }
    }

    /// R6-79: a world-scoped deny must bite where it applies and stay silent elsewhere; a scoped grant likewise.
    #[test]
    fn a_world_scoped_node_applies_in_that_world_only() {
        let user = vec![
            n("fly", true),
            n_at("fly", false, "global", "world_nether", 0, "{}"),
            n_at("nether.only", true, "global", "WORLD_NETHER", 0, "{}"),
        ];
        let nether = resolve(&user, &GroupTable::new(), "default", &in_world("world_nether", "nether", "survival"), 0);
        assert_eq!(nether.get("fly"), Some(false), "the scoped deny applies in the nether");
        assert_eq!(nether.get("nether.only"), Some(true));
        let overworld = resolve(&user, &GroupTable::new(), "default", &in_world("world", "normal", "survival"), 0);
        assert_eq!(overworld.get("fly"), Some(true), "the scoped deny does not apply in the overworld");
        assert_eq!(overworld.get("nether.only"), None);
    }

    /// The more specific context set wins whatever order the rows come back in,
    /// so the scoped deny holds even when SQL returns it before the global grant.
    #[test]
    fn a_scoped_deny_beats_the_global_grant_in_either_row_order() {
        let scoped = n_at("fly", false, "global", "world_nether", 0, "{}");
        let nether = in_world("world_nether", "nether", "survival");
        for user in [vec![scoped.clone(), n("fly", true)], vec![n("fly", true), scoped.clone()]] {
            assert_eq!(resolve(&user, &GroupTable::new(), "default", &nether, 0).get("fly"), Some(false));
        }
        // A higher-weight group's own global row still overrides a lower group's scoped one.
        let g = groups(&[
            ("low", vec![scoped.clone(), n("weight.1", true)]),
            ("high", vec![n("fly", true), n("weight.9", true)]),
        ]);
        let user = vec![n("group.low", true), n("group.high", true)];
        assert_eq!(resolve(&user, &g, "default", &nether, 0).get("fly"), Some(true));
    }

    /// Every ordering of `rows`, so a test can prove the outcome does not depend on the order SQL returned them in.
    fn permutations(rows: &[PermNode]) -> Vec<Vec<PermNode>> {
        if rows.len() <= 1 {
            return vec![rows.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..rows.len() {
            let mut rest = rows.to_vec();
            let head = rest.remove(i);
            for mut tail in permutations(&rest) {
                tail.insert(0, head.clone());
                out.push(tail);
            }
        }
        out
    }

    fn fly_in_every_order(rows: Vec<PermNode>, ctx: &Context) -> Vec<Option<bool>> {
        permutations(&rows).iter().map(|user| resolve(user, &GroupTable::new(), "default", ctx, 0).get("fly")).collect()
    }

    /// Context rank: a set with a `server` key outranks one with only a `world` key, whatever the sizes.
    #[test]
    fn a_server_scoped_node_outranks_a_world_scoped_one_in_every_row_order() {
        let rows = vec![
            n_at("fly", false, "meetups", "global", 0, "{}"),
            n_at("fly", true, "global", "world", 0, "{}"),
            n("fly", true),
        ];
        let got = fly_in_every_order(rows, &in_world("world", "normal", "survival"));
        assert!(got.iter().all(|v| *v == Some(false)), "{got:?}");
    }

    /// A set with a `world` key outranks a larger set without one (`{gamemode, dimension-type}` is two pairs, a world one).
    #[test]
    fn a_world_key_outranks_a_larger_set_without_one_in_every_row_order() {
        let rows = vec![
            n_at("fly", false, "global", "global", 0, r#"{"gamemode":"creative","dimension-type":"nether"}"#),
            n_at("fly", true, "global", "world_nether", 0, "{}"),
            n("fly", false),
        ];
        let got = fly_in_every_order(rows, &in_world("world_nether", "nether", "creative"));
        assert!(got.iter().all(|v| *v == Some(true)), "{got:?}");
    }

    /// Equal-rank sets compare entry by entry (key, then value) descending, so `{gamemode}` beats
    /// `{dimension-type}` in any row order; identical sets deduplicate to the last loaded row.
    #[test]
    fn equal_rank_conflicts_resolve_deterministically_in_every_row_order() {
        let ctx = in_world("world_nether", "nether", "creative");
        let rows = vec![
            n_at("fly", true, "global", "global", 0, r#"{"gamemode":"creative"}"#),
            n_at("fly", false, "global", "global", 0, r#"{"dimension-type":"nether"}"#),
        ];
        let got = fly_in_every_order(rows, &ctx);
        assert!(got.iter().all(|v| *v == Some(true)), "{got:?}");
        let world = in_world("world", "normal", "survival");
        let (grant, deny) = (n_at("fly", true, "global", "world", 0, "{}"), n_at("fly", false, "global", "world", 0, "{}"));
        assert_eq!(resolve(&[grant.clone(), deny.clone()], &GroupTable::new(), "default", &world, 0).get("fly"), Some(false));
        assert_eq!(resolve(&[deny, grant], &GroupTable::new(), "default", &world, 0).get("fly"), Some(true));
    }

    /// Traversal is depth-first pre-order with per-holder parent sorting:
    /// weight descending, primary group first, then name ascending; the first holder with a key wins.
    #[test]
    fn equal_weight_groups_resolve_by_name_unless_one_is_primary() {
        let g = groups(&[
            ("builder", vec![n("fly", true), n("weight.5", true)]),
            ("vip", vec![n("fly", false), n("weight.5", true)]),
        ]);
        let user = vec![n("group.vip", true), n("group.builder", true)];
        assert_eq!(resolve(&user, &g, "default", "meetups", 0).get("fly"), Some(true), "builder sorts before vip");
        assert_eq!(resolve(&user, &g, "vip", "meetups", 0).get("fly"), Some(false), "the primary group goes first");
    }

    #[test]
    fn a_heavy_groups_light_parent_outranks_a_middling_sibling_branch() {
        let g = groups(&[
            ("high", vec![n("group.base", true), n("weight.100", true)]),
            ("base", vec![n("perk", true), n("weight.1", true)]),
            ("mid", vec![n("perk", false), n("weight.50", true)]),
        ]);
        let user = vec![n("group.mid", true), n("group.high", true)];
        assert_eq!(resolve(&user, &g, "default", "meetups", 0).get("perk"), Some(true), "high, base, then mid");
    }

    /// The loader's edge cases: a JSON `null` or an empty `server`/`world` column is the empty set, numbers and
    /// booleans are their string form, malformed JSON never holds.
    #[test]
    fn context_columns_handle_null_scalars_and_malformed_json() {
        assert_eq!(ContextSet::parse("", "", "null"), ContextSet::parse("global", "global", "{}"));
        let in_one = in_world("1", "normal", "survival");
        let in_true = in_world("true", "normal", "survival");
        let by = |contexts: &str, c: &Context| resolve(&[n_at("x", true, "", "", 0, contexts)], &GroupTable::new(), "default", c, 0).get("x");
        assert_eq!(by("null", &in_one), Some(true));
        assert_eq!(by(r#"{"world":1}"#, &in_one), Some(true));
        assert_eq!(by(r#"{"world":true}"#, &in_true), Some(true));
        assert_eq!(by(r#"{"world":1}"#, &in_true), None);
        assert_eq!(by(r#"{"world":null}"#, &in_one), None, "a null value inside the object fails closed");
        assert_eq!(by("{not json", &in_one), None);
    }

    // ---- node order inside a holder, inheritance rows, weight, meta ----

    const FAR: i64 = 9_999_999;

    fn temp(perm: &str, value: bool, expiry: i64) -> PermNode {
        n_at(perm, value, "global", "global", expiry, "{}")
    }

    fn scoped(perm: &str, value: bool, world: &str) -> PermNode {
        n_at(perm, value, "global", world, 0, "{}")
    }

    fn every_order(rows: Vec<PermNode>, g: &GroupTable, primary: &str, ctx: &Context, now: i64) -> Vec<Resolved> {
        permutations(&rows).iter().map(|user| resolve(user, g, primary, ctx, now)).collect()
    }

    /// Highest-priority meta keeps the first offer on a tie, in context-then-node order, never row-load order.
    #[test]
    fn same_holder_prefix_and_suffix_ties_follow_the_node_order() {
        let none = GroupTable::new();
        let world = in_world("world", "normal", "survival");
        let prefix = |rows: Vec<PermNode>| -> Vec<Option<String>> {
            every_order(rows, &none, "default", &world, 0).into_iter().map(|r| r.prefix).collect()
        };
        let all = |got: Vec<Option<String>>, want: &str| {
            assert!(got.iter().all(|p| p.as_deref() == Some(want)), "want {want}: {got:?}");
        };
        all(prefix(vec![n("prefix.5.&aZed", true), n("prefix.5.&aAlpha", true)]), "&aAlpha");
        all(prefix(vec![n("prefix.5.&aPerm", true), temp("prefix.5.&tTemp", true, FAR)]), "&tTemp");
        all(prefix(vec![temp("prefix.5.&zSoon", true, 8_000_000), temp("prefix.5.&aLate", true, FAR)]), "&zSoon");
        all(prefix(vec![n("prefix.5.&aGlobal", true), scoped("prefix.5.&wScoped", true, "world")]), "&wScoped");
        let suffix = every_order(vec![n("suffix.2.&2b", true), n("suffix.2.&1a", true)], &none, "default", &world, 0);
        assert!(suffix.iter().all(|r| r.suffix.as_deref() == Some("&1a")), "{suffix:?}");
    }

    /// A holder's parents are ordered by context set first (`getOwnInheritanceNodes`), so a world-scoped parent comes
    /// before a global one whatever their names; name order holds only inside one set.
    #[test]
    fn context_scoped_parents_come_before_global_ones() {
        // `base` is the stored primary group: it sorts first, so the order of the other two shows the set order.
        let g = groups(&[("alpha", vec![n("fly", true)]), ("zeta", vec![n("fly", false)]), ("base", vec![])]);
        let rows = vec![n("group.base", true), n("group.alpha", true), n_at("group.zeta", true, "global", "world_nether", 0, "{}")];
        let nether = in_world("world_nether", "nether", "survival");
        for r in every_order(rows.clone(), &g, "base", &nether, 0) {
            assert_eq!(r.get("fly"), Some(false), "the scoped parent zeta is walked first");
        }
        for r in every_order(rows, &g, "base", &in_world("world", "normal", "survival"), 0) {
            assert_eq!(r.get("fly"), Some(true), "its context does not hold, so alpha");
        }
    }

    /// Distinctness keys on `(key, contexts, has_expiry)`: temporary and permanent nodes coexist,
    /// temporary sorts first, two temporary nodes deduplicate to the last loaded, and expired nodes are skipped after deduplication.
    #[test]
    fn temporary_and_permanent_nodes_of_one_key_coexist() {
        let none = GroupTable::new();
        let ctx = in_world("world", "normal", "survival");
        let fly = |rows: Vec<PermNode>, now: i64| -> Vec<Option<bool>> {
            every_order(rows, &none, "default", &ctx, now).into_iter().map(|r| r.get("fly")).collect()
        };
        assert!(fly(vec![n("fly", true), temp("fly", false, FAR)], 0).iter().all(|v| *v == Some(false)));
        let first = resolve(&[temp("fly", true, 9_000_000), temp("fly", false, 8_000_000)], &none, "default", &ctx, 0);
        let second = resolve(&[temp("fly", false, 8_000_000), temp("fly", true, 9_000_000)], &none, "default", &ctx, 0);
        assert_eq!((first.get("fly"), second.get("fly")), (Some(false), Some(true)), "the last loaded row wins");
        assert!(fly(vec![n("Fly", true), n("fly", false)], 0).iter().all(|v| *v == Some(true)), "`F` sorts before `f`");
        assert!(fly(vec![n("fly", true), temp("fly", false, 5)], 10).iter().all(|v| *v == Some(true)), "expired is skipped");
    }

    /// An expired row still replaces an earlier row of the same `(key, contexts, has_expiry)` before expiry pruning.
    #[test]
    fn an_expired_row_still_replaces_an_earlier_row_of_its_key() {
        let none = GroupTable::new();
        let ctx = in_world("world", "normal", "survival");
        let live_first = resolve(&[temp("fly", true, FAR), temp("fly", false, 5)], &none, "default", &ctx, 10);
        let expired_first = resolve(&[temp("fly", false, 5), temp("fly", true, FAR)], &none, "default", &ctx, 10);
        assert_eq!((live_first.get("fly"), expired_first.get("fly")), (None, Some(true)));
    }

    /// Group names are lowercased and weights normalized so case/leading-zero variants deduplicate.
    #[test]
    fn group_and_weight_keys_are_canonical() {
        let g = groups(&[("vip", vec![n("perk", true)])]);
        let ctx = in_world("world", "normal", "survival");
        for rows in [vec![n("group.VIP", true), n("group.vip", false)], vec![n("group.vip", false), n("group.VIP", true)]] {
            let want = if rows[1].value { Some(true) } else { None };
            assert_eq!(resolve(&rows, &g, "default", &ctx, 0).get("perk"), want, "{rows:?}");
        }
        let g = groups(&[
            ("heavy", vec![n("perk", true), n("weight.05", true), n("weight.5", false)]),
            ("light", vec![n("perk", false), n("weight.4", true)]),
        ]);
        let user = vec![n("group.light", true), n("group.heavy", true)];
        assert_eq!(resolve(&user, &g, "default", &ctx, 0).weight, 5);
    }

    /// The primary group is not an implicit parent; `default` is added only when the user has no
    /// global true group (or no stored primary).
    #[test]
    fn default_is_inherited_only_when_needed() {
        let g = groups(&[
            ("default", vec![n("from.default", true), n("weight.1", true), n("prefix.1.&7def", true)]),
            ("vip", vec![n("from.vip", true), n("weight.5", true)]),
        ]);
        let ctx = in_world("world", "normal", "survival");
        let vip_only = resolve(&[n("group.vip", true)], &g, "vip", &ctx, 0);
        assert_eq!((vip_only.get("from.vip"), vip_only.get("from.default")), (Some(true), None));
        assert_eq!((vip_only.weight, vip_only.prefix, vip_only.primary_group.as_str()), (5, None, "vip"));
        // The primary group is never a node: stored `vip` without a `group.vip` row falls back to `default`.
        let none = resolve(&[], &g, "vip", &ctx, 0);
        assert_eq!((none.get("from.vip"), none.get("from.default"), none.primary_group.as_str()), (None, Some(true), "default"));
        // A false `group.default` row with no other global group is replaced by a true one.
        let denied = resolve(&[n("group.default", false)], &g, "default", &ctx, 0);
        assert_eq!(denied.get("from.default"), Some(true));
        assert_eq!(denied.get("group.default"), Some(true));
        // No stored primary row but a global group: the primary becomes that group and no default is added.
        let no_row = resolve_with(&[n("group.vip", true)], &g, None, PrimaryCalc::Stored, &ctx, 0);
        assert_eq!((no_row.get("from.default"), no_row.primary_group.as_str()), (None, "vip"));
        // A stored primary that is not a member is repaired to the first global group.
        let repaired = resolve(&[n("group.vip", true)], &g, "default", &ctx, 0);
        assert_eq!((repaired.get("from.default"), repaired.primary_group.as_str()), (None, "vip"));
        // Only global groups count: a world-scoped `group.vip` does not stop `default` being given.
        let scoped_only = resolve(&[n_at("group.vip", true, "global", "world", 0, "{}")], &g, "vip", &ctx, 0);
        assert_eq!((scoped_only.get("from.vip"), scoped_only.get("from.default")), (Some(true), Some(true)));
    }

    /// `parents-by-weight`: published primary is the heaviest of the user's own applying parents,
    /// first on a tie, falling back to stored; stored still orders equal-weight parents.
    #[test]
    fn primary_group_calculation_follows_the_configured_method() {
        let g = groups(&[
            ("default", vec![n("from.default", true), n("weight.1", true)]),
            ("vip", vec![n("from.vip", true), n("weight.10", true), n("group.base", true)]),
            ("base", vec![n("weight.99", true)]),
            ("alpha", vec![]),
            ("zeta", vec![]),
            ("plain", vec![]),
        ]);
        let ctx = in_world("world", "normal", "survival");
        let rows = vec![n("group.default", true), n("group.vip", true)];
        let primary = |calc: PrimaryCalc, stored: Option<&str>, rows: &[PermNode]| {
            resolve_with(rows, &g, stored, calc, &ctx, 0).primary_group
        };
        assert_eq!(primary(PrimaryCalc::ParentsByWeight, Some("default"), &rows), "vip");
        assert_eq!(primary(PrimaryCalc::Stored, Some("default"), &rows), "default");
        // `AllParentsByWeight` looks through the whole traversal: `base` (99) is vip's parent.
        assert_eq!(primary(PrimaryCalc::AllParentsByWeight, Some("default"), &rows), "base");
        // Equal weights: the first parent in node order keeps the tie (`weight > best`).
        let tied = vec![n("group.zeta", true), n("group.alpha", true)];
        assert_eq!(primary(PrimaryCalc::ParentsByWeight, Some("zeta"), &tied), "alpha");
        // No parents at all falls back to the stored value, and `default` is given when nothing is stored.
        assert_eq!(primary(PrimaryCalc::ParentsByWeight, Some("vip"), &[]), "default");
        // Stock config, no `luckperms_players` row, only `group.vip`: no repair, so `default` is added and inherited,
        // and `vip` (weight 10) outweighs it.
        let stock = resolve_with(&[n("group.vip", true)], &g, None, PrimaryCalc::ParentsByWeight, &ctx, 0);
        assert_eq!((stock.primary_group.as_str(), stock.get("from.default"), stock.get("from.vip")), ("vip", Some(true), Some(true)));
        // The stored value keeps ordering equal-weight parents even when another group is published.
        let eq = groups(&[("a", vec![n("fly", false)]), ("b", vec![n("fly", true)])]);
        let rows = vec![n("group.a", true), n("group.b", true)];
        let r = resolve_with(&rows, &eq, Some("b"), PrimaryCalc::ParentsByWeight, &ctx, 0);
        assert_eq!((r.get("fly"), r.primary_group.as_str()), (Some(true), "a"), "stored `b` goes first, `a` is published");
        // Ghosts: a deleted or renamed group still named by a user node is not loaded (`getIfLoaded` is null), so
        // `ParentsByWeight` and the traversal skip it, while `giveDefaultIfNeeded` still counts the node.
        let ghost_first = vec![n("group.ghost", true), n("group.plain", true)];
        assert_eq!(primary(PrimaryCalc::ParentsByWeight, Some("default"), &ghost_first), "plain");
        assert_eq!(primary(PrimaryCalc::AllParentsByWeight, Some("default"), &ghost_first), "plain");
        let ghost_only = resolve_with(&[n("group.ghost", true)], &g, Some("vip"), PrimaryCalc::ParentsByWeight, &ctx, 0);
        assert_eq!(ghost_only.primary_group, "vip", "no loaded parent: the stored value");
        assert_eq!(ghost_only.get("from.default"), None, "the ghost node still stops `default` being given");
    }

    /// Expiry pruning runs after settling `default`, so an expired temporary group still stops `default` from being added.
    #[test]
    fn an_expired_temporary_group_still_stops_default_being_given() {
        let g = groups(&[("default", vec![n("from.default", true)]), ("vip", vec![n("from.vip", true)])]);
        let ctx = in_world("world", "normal", "survival");
        let r = resolve_with(&[temp("group.vip", true, 5)], &g, Some("vip"), PrimaryCalc::Stored, &ctx, 10);
        assert_eq!((r.get("from.vip"), r.get("from.default")), (None, None));
    }

    /// Repairing a stale stored primary follows `cmp_nodes`: temporary parents before permanent,
    /// sooner expiry first, then group key ascending (matching SQL primary-group repair).
    #[test]
    fn settle_primary_repair_prefers_temporary_and_sooner_expiry_over_permanent() {
        let g = groups(&[
            ("donor", vec![]),
            ("staff", vec![]),
            ("vip", vec![]),
        ]);
        let ctx = in_world("world", "normal", "survival");
        let rows = vec![n("group.donor", true), temp("group.staff", true, 2_000)];
        let repaired = resolve_with(&rows, &g, Some("vip"), PrimaryCalc::Stored, &ctx, 100);
        assert_eq!(repaired.primary_group, "staff", "temporary parent beats permanent donor");

        let rows_two_temp = vec![
            n("group.donor", true),
            temp("group.staff", true, 2_000),
            temp("group.vip", true, 1_500),
        ];
        let repaired_sooner = resolve_with(&rows_two_temp, &g, Some("removed"), PrimaryCalc::Stored, &ctx, 100);
        assert_eq!(repaired_sooner.primary_group, "vip", "sooner expiry wins among temporary parents");
    }

    /// No `luckperms_players` row is a null stored value, which matches no group (the user is repaired to the first
    /// global group, `stored` calculation); a row naming `default` is a stored `default`.
    #[test]
    fn no_players_row_is_null_not_default() {
        let g = groups(&[("alpha", vec![n("weight.1", true)]), ("default", vec![n("weight.1", true)])]);
        let ctx = in_world("world", "normal", "survival");
        let rows = vec![n("group.alpha", true), n("group.default", true)];
        let no_row = resolve_with(&rows, &g, None, PrimaryCalc::Stored, &ctx, 0);
        let default_row = resolve_with(&rows, &g, Some("default"), PrimaryCalc::Stored, &ctx, 0);
        assert_eq!((no_row.primary_group.as_str(), default_row.primary_group.as_str()), ("alpha", "default"));
    }

    /// A newer false `group.<name>` row cancels an older true one, and a later true row restores it.
    #[test]
    fn a_later_false_inheritance_row_cancels_the_group() {
        let g = groups(&[("vip", vec![n("perk", true)])]);
        let ctx = in_world("world", "normal", "survival");
        let cancelled = resolve(&[n("group.vip", true), n("group.vip", false)], &g, "default", &ctx, 0);
        let restored = resolve(&[n("group.vip", false), n("group.vip", true)], &g, "default", &ctx, 0);
        assert_eq!((cancelled.get("perk"), restored.get("perk")), (None, Some(true)));
    }

    /// Group weight ignores contexts and node value, checking only unexpired nodes.
    #[test]
    fn group_weight_ignores_context_and_value() {
        let ctx = in_world("world", "normal", "survival");
        let g = groups(&[
            ("heavy", vec![n("perk", true), scoped("weight.100", true, "world_nether")]),
            ("light", vec![n("perk", false), n("weight.50", true)]),
        ]);
        let user = vec![n("group.light", true), n("group.heavy", true)];
        let r = resolve(&user, &g, "default", &ctx, 0);
        assert_eq!((r.get("perk"), r.weight), (Some(true), 100), "the nether-scoped weight still counts");
        let g = groups(&[
            ("heavy", vec![n("perk", true), n("weight.100", false)]),
            ("light", vec![n("perk", false), n("weight.50", true)]),
        ]);
        assert_eq!(resolve(&user, &g, "default", &ctx, 0).get("perk"), Some(true), "a false weight node counts too");
        let g = groups(&[
            ("heavy", vec![n("perk", true), temp("weight.100", true, 5)]),
            ("light", vec![n("perk", false), n("weight.50", true)]),
        ]);
        assert_eq!(resolve(&user, &g, "default", &ctx, 10).get("perk"), Some(false), "an expired weight is ignored");
    }

    /// A false meta node earlier in traversal cancels the same meta key later.
    #[test]
    fn a_false_meta_copy_cancels_the_same_key_later_in_the_traversal() {
        let ctx = in_world("world", "normal", "survival");
        let g = groups(&[
            ("staff", vec![n("prefix.5.&cStaff", true), n("weight.10", true)]),
            ("other", vec![n("prefix.1.&7Other", true), n("weight.1", true)]),
        ]);
        let user = vec![n("group.staff", true), n("group.other", true), n("prefix.5.&cStaff", false)];
        assert_eq!(resolve(&user, &g, "default", &ctx, 0).prefix.as_deref(), Some("&7Other"), "the player's false copy");
        let g = groups(&[
            ("a", vec![n("prefix.5.&cX", false), n("weight.20", true)]),
            ("b", vec![n("prefix.5.&cX", true), n("weight.10", true)]),
            ("c", vec![n("prefix.1.&7low", true), n("weight.1", true)]),
        ]);
        let user = vec![n("group.a", true), n("group.b", true), n("group.c", true)];
        assert_eq!(resolve(&user, &g, "default", &ctx, 0).prefix.as_deref(), Some("&7low"), "an earlier group's copy");
    }

    /// Context sets compare entry by entry (key, then value) rather than joined text.
    #[test]
    fn context_sets_compare_entry_by_entry_not_by_joined_text() {
        let set = |c: &str| ContextSet::parse("global", "global", c);
        let (dim, dimtype) = (set(r#"{"dimension":"x"}"#), set(r#"{"dimension-type":"y"}"#));
        assert_eq!(dim.cmp_descending(&dimtype), Ordering::Greater, "`dimension-type` is the greater entry, so it goes first");
        let (long, short) = (set(r#"{"a":"x!","b":"1"}"#), set(r#"{"a":"x","b":"1"}"#));
        assert_eq!(long.cmp_descending(&short), Ordering::Less, "`x!` > `x` although `x!,` < `x,` as text");
        assert_eq!(short.cmp_descending(&short.clone()), Ordering::Equal);
    }

    #[test]
    fn dimension_kind_maps_dimension_types() {
        assert_eq!(dimension_kind("minecraft:overworld"), "normal");
        assert_eq!(dimension_kind("minecraft:the_nether"), "nether");
        assert_eq!(dimension_kind("minecraft:the_end"), "the_end");
        assert_eq!(dimension_kind("uhc:lobby"), "normal");
    }

    #[test]
    fn context_json_matches_world_dimension_and_gamemode_and_needs_every_pair() {
        let user = vec![
            n_at("creative", true, "global", "global", 0, r#"{"gamemode":"creative"}"#),
            n_at("nethery", false, "global", "global", 0, r#"{"dimension-type":["nether"]}"#),
            n_at("both", true, "global", "global", 0, r#"{"gamemode":"creative","world":"world_nether"}"#),
            n_at("two_worlds", true, "global", "global", 0, r#"{"world":["world","world_nether"]}"#),
            n_at("server_ok", true, "global", "global", 0, r#"{"server":"MEETUPS"}"#),
        ];
        let r = resolve(&user, &GroupTable::new(), "default", &in_world("world_nether", "nether", "creative"), 0);
        assert_eq!(r.get("creative"), Some(true));
        assert_eq!(r.get("nethery"), Some(false));
        assert_eq!(r.get("both"), Some(true));
        assert_eq!(r.get("two_worlds"), Some(true), "at-least-one-value-per-key: one held world is enough");
        assert_eq!(r.get("server_ok"), Some(true));
        let r = resolve(&user, &GroupTable::new(), "default", &in_world("world", "normal", "survival"), 0);
        assert_eq!(r.get("creative"), None);
        assert_eq!(r.get("nethery"), None);
        assert_eq!(r.get("both"), None);
    }

    #[test]
    fn higher_group_weight_beats_lower() {
        let user = vec![n("group.low", true), n("group.high", true)];
        let g = groups(&[
            ("low", vec![n("foo.bar", false), n("weight.10", true)]),
            ("high", vec![n("foo.bar", true), n("weight.50", true)]),
        ]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.get("foo.bar"), Some(true));
        assert_eq!(r.weight, 50);
    }

    #[test]
    fn user_nodes_beat_group_nodes() {
        let user = vec![n("group.staff", true), n("foo.bar", false)];
        let g = groups(&[("staff", vec![n("foo.bar", true), n("weight.10", true)])]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.get("foo.bar"), Some(false));
    }

    #[test]
    fn prefix_is_highest_priority_across_user_and_groups() {
        let user = vec![n("group.staff", true), n("prefix.20.&7user", true)];
        let g = groups(&[(
            "staff",
            vec![n("prefix.10.&8low", true), n("prefix.100.&cSTAFF", true), n("weight.100", true)],
        )]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.prefix.as_deref(), Some("&cSTAFF"));
        assert_eq!(r.weight, 100);
    }

    #[test]
    fn equal_priority_user_beats_group() {
        let user = vec![n("prefix.5.&auser", true)];
        let g = groups(&[("default", vec![n("prefix.5.&7group", true), n("weight.1", true)])]);
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!(r.prefix.as_deref(), Some("&auser"));
    }

    /// Meta resolves through the same inheritance walk as permissions: highest priority wins,
    /// and among equal priorities the first holder in traversal order wins.
    #[test]
    fn equal_priority_meta_goes_to_the_first_group_in_traversal_order() {
        let g = groups(&[
            ("builder", vec![n("prefix.5.&bbuilder", true), n("suffix.5.&bB", true), n("weight.5", true)]),
            ("vip", vec![n("prefix.5.&6vip", true), n("suffix.5.&6V", true), n("weight.5", true)]),
        ]);
        let user = vec![n("group.vip", true), n("group.builder", true)];
        let r = resolve(&user, &g, "default", "meetups", 0);
        assert_eq!((r.prefix.as_deref(), r.suffix.as_deref()), (Some("&bbuilder"), Some("&bB")), "name order");
        let r = resolve(&user, &g, "vip", "meetups", 0);
        assert_eq!((r.prefix.as_deref(), r.suffix.as_deref()), (Some("&6vip"), Some("&6V")), "primary first");
    }

    #[test]
    fn equal_priority_meta_prefers_the_heavier_group_and_a_higher_priority_still_wins() {
        let g = groups(&[
            ("heavy", vec![n("prefix.5.&cheavy", true), n("weight.100", true)]),
            ("light", vec![n("prefix.5.&7light", true), n("weight.1", true)]),
            ("loud", vec![n("prefix.9.&5loud", true), n("weight.0", true)]),
        ]);
        let user = vec![n("group.light", true), n("group.heavy", true)];
        assert_eq!(resolve(&user, &g, "default", "meetups", 0).prefix.as_deref(), Some("&cheavy"));
        let user = vec![n("group.light", true), n("group.heavy", true), n("group.loud", true)];
        assert_eq!(resolve(&user, &g, "default", "meetups", 0).prefix.as_deref(), Some("&5loud"));
    }

    #[test]
    fn suffix_is_independent_of_prefix_and_keeps_its_text() {
        let user = vec![n("group.vip", true), n("suffix.1. &6&l⭐", true), n("suffix.0.&8low", true)];
        let g = groups(&[("vip", vec![n("prefix.3.&3[VIP] &r", true), n("suffix.5.&cgroup", true)])]);
        let r = resolve(&user, &g, "vip", "meetups", 0);
        assert_eq!(r.suffix.as_deref(), Some("&cgroup"));
        assert_eq!(r.prefix.as_deref(), Some("&3[VIP] &r"));
    }

    #[test]
    fn default_group_is_always_inherited_and_suffix_absent_when_unset() {
        let g = groups(&[("default", vec![n("base.perm", true)])]);
        let r = resolve(&[], &g, "default", "meetups", 0);
        assert_eq!(r.get("base.perm"), Some(true));
        assert_eq!(r.suffix, None);
    }

    #[test]
    fn equal_resolutions_compare_equal_regardless_of_row_order() {
        let a = resolve(&[n("x.one", true), n("x.two", false)], &GroupTable::new(), "default", "s", 0);
        let b = resolve(&[n("x.two", false), n("x.one", true)], &GroupTable::new(), "default", "s", 0);
        assert_eq!(a, b);
    }

    #[test]
    fn prefix_and_suffix_unescape_special_characters_and_deduplicate_canonically() {
        let user = vec![
            n(r"prefix.10.&7[v1\.0] ", true),
            n(r"suffix.5. &61\/2 \$VIP \n", true),
        ];
        let r = resolve(&user, &GroupTable::new(), "default", "meetups", 0);
        assert_eq!(r.prefix.as_deref(), Some("&7[v1.0] "));
        assert_eq!(r.suffix.as_deref(), Some(r" &61/2 $VIP \n"));

        // Escaped and unescaped forms share one canonical key, so a false user copy cancels the group's prefix.
        let g = groups(&[
            ("vip", vec![n(r"prefix.10.&aDr\. ", true), n("weight.10", true)]),
            ("default", vec![n("prefix.1.&7Def ", true), n("weight.1", true)]),
        ]);
        let user = vec![n("group.vip", true), n("group.default", true), n("prefix.10.&aDr. ", false)];
        assert_eq!(resolve(&user, &g, "vip", "meetups", 0).prefix.as_deref(), Some("&7Def "));
    }

    #[test]
    fn padded_group_keys_canonicalize_for_deduplication() {
        let g = groups(&[("vip", vec![n("perk", true)])]);
        let cancelled = resolve(&[n("group. vip ", true), n("group.vip", false)], &g, "default", "meetups", 0);
        assert_eq!(cancelled.get("perk"), None);
    }

    #[test]
    fn resolve_group_own_nodes_filters_contexts_and_deduplicates_latest_row() {
        let rows = vec![
            // Duplicate rows: later row (false) must win over earlier row (true).
            n("app.fly", true),
            n("app.fly", false),
            // Scoped to another server: must not apply in "lobby".
            n_at("app.other", true, "survival", "global", 0, "{}"),
            // Scoped to a specific world: must not apply in bare server context.
            n_at("app.nether", true, "global", "world_nether", 0, "{}"),
            // Global grant overridden by more specific server=lobby deny (regardless of row order).
            n_at("app.build", false, "lobby", "global", 0, "{}"),
            n_at("app.build", true, "global", "global", 0, "{}"),
            // Expired node: must be excluded.
            n_at("app.expired", true, "global", "global", 50, "{}"),
            // Live temporary node: must be included.
            n_at("app.temp", true, "global", "global", 200, "{}"),
        ];
        let ctx = Context::from("lobby");
        let nodes = resolve_group_own_nodes(&rows, &ctx, 100);
        let lookup = |k: &str| nodes.iter().find(|(key, _)| key == k).map(|(_, v)| *v);
        assert_eq!(lookup("app.fly"), Some(false), "latest duplicate row must win");
        assert_eq!(lookup("app.other"), None, "other-server row must be filtered out");
        assert_eq!(lookup("app.nether"), None, "world-scoped row must be filtered out in bare server context");
        assert_eq!(lookup("app.build"), Some(false), "more specific server context must override global");
        assert_eq!(lookup("app.expired"), None, "expired row must be excluded");
        assert_eq!(lookup("app.temp"), Some(true), "live temp row must apply");
    }

    #[test]
    fn meta_kv_and_group_own_affixes_parse_and_resolve() {
        let m = n(r"meta.Team\.Color.#FF5500 🔥", true);
        assert_eq!(m.meta_entry(), Some(("team.color", "#FF5500 🔥")));
        assert_eq!(m.key(), r"meta.team\.color.#FF5500 🔥");
        assert_eq!(n("meta.single", true).meta_entry(), None);

        let rows = vec![
            n("prefix.10.&7low ", true),
            n("prefix.100.&cVIP ", true),
            n_at("prefix.200.&bNether ", true, "global", "world_nether", 0, "{}"),
            n("suffix.5. ⭐", true),
            n_at("suffix.50. expired", true, "global", "global", 5, "{}"),
        ];
        let (p, s) = resolve_group_own_affixes(&rows, &Context::from("global"), 10);
        assert_eq!(p.as_deref(), Some("&cVIP "));
        assert_eq!(s.as_deref(), Some(" ⭐"));
    }
}
