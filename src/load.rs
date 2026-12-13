//! The loader's bookkeeping, free of host calls: which queries a player's
//! permissions still owe, what came back, and which resolutions changed since the
//! last publish. `lib.rs` moves the queries and their results across the `db`
//! interface; this module decides what they mean.
//!
//! A join (or a refresh) starts a job per player: one `luckperms_players` query and one
//! `luckperms_user_permissions` query. The group table is shared: one
//! `luckperms_group_permissions` query serves every job in a cycle. A job finishes when
//! both its rows are in and the group table is loaded, then resolves and publishes only if
//! the result differs from the last publish.

use std::collections::{BTreeMap, HashMap};

use crate::resolve::{Context, GroupTable, PermNode, PrimaryCalc, Resolved, normalize_group, resolve_with};

/// One query the loader owes the database. Players are keyed by their dashed UUID.
/// The `u64` is the generation the query was issued in (refresh cycle for the
/// group table, per-player job for player rows): a result whose generation no
/// longer matches is stale and dropped, never published over fresher data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Work {
    Groups(u64),
    GroupNames(u64),
    Player(String, u64),
    User(String, u64),
}

/// A changed resolution for one player, to publish with `perms.set-player-perms`.
#[derive(Clone, Debug, PartialEq)]
pub struct Publish {
    pub uuid: String,
    pub resolved: Resolved,
}

/// The state of one part of a job.
#[derive(Clone, Debug, PartialEq)]
enum Part<T> {
    /// Not yet asked for.
    Owed,
    /// Asked for; the answer has not come back.
    Sent,
    /// Answered.
    Done(T),
}

impl<T> Part<T> {
    fn is_done(&self) -> bool {
        matches!(self, Part::Done(_))
    }
    fn is_pending(&self) -> bool {
        matches!(self, Part::Owed | Part::Sent)
    }
}

/// One player's resolution in progress. The player part holds the primary group, `None`
/// when there is no `luckperms_players` row (the `default` group then).
#[derive(Debug)]
struct Job {
    player: Part<Option<String>>,
    user: Part<Vec<PermNode>>,
    /// Generation of this job; results stamped with any other generation are stale.
    generation: u64,
}

/// Default periodic refresh interval (`refresh-secs`).
pub const DEFAULT_REFRESH_SECS: u32 = 30;
/// Maximum disconnected players retained in the bounded offline LRU cache so
/// reconnects can publish permissions synchronously on tick 0 without unbounded RAM growth.
pub const DEFAULT_OFFLINE_CACHE_CAP: usize = 512;

/// Plugin configuration (`plugins/perms/config.yml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub server_context: String,
    pub refresh_secs: u32,
    /// `primary-group-calculation`: `parents-by-weight` by default unless configured otherwise.
    pub primary_calc: PrimaryCalc,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_context: "global".to_string(),
            refresh_secs: DEFAULT_REFRESH_SECS,
            primary_calc: PrimaryCalc::default(),
        }
    }
}

impl Config {
    /// Parse `config.yml`, accepting hyphenated and underscored keys (plus LuckPerms's `server` key).
    pub fn parse(text: &str) -> Result<Self, serde_yaml::Error> {
        let mut config = Self::default();
        let value = serde_yaml::from_str::<serde_yaml::Value>(text)?;
        let context = value
            .get("server-context")
            .or_else(|| value.get("server_context"))
            .or_else(|| value.get("server"));
        if let Some(context) = context.and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            config.server_context = context.to_string();
        }
        let secs = value.get("refresh-secs").or_else(|| value.get("refresh_secs"));
        if let Some(secs) = secs.and_then(|v| v.as_u64()) {
            config.refresh_secs = secs.clamp(1, 3600) as u32;
        }
        let calc = value
            .get("primary-group-calculation")
            .or_else(|| value.get("primary_group_calculation"));
        if let Some(calc) = calc.and_then(|v| v.as_str()) {
            config.primary_calc = PrimaryCalc::parse(calc);
        }
        Ok(config)
    }
}

/// The rows one player resolved from last, the context they were resolved in, and the earliest
/// future expiry timestamp (`expiry > now`) that can change their resolution.
struct Cached {
    /// The stored primary group, `None` when the player has no `luckperms_players` row.
    primary: Option<String>,
    user: Vec<PermNode>,
    ctx: Context,
    /// Earliest future expiry timestamp (unix seconds) across `user` and `groups` as of the last resolve.
    next_expiry: Option<i64>,
}

/// Disconnected player entry retained in the bounded offline LRU cache.
struct OfflineCached {
    cached: Cached,
    last_resolved: Option<Resolved>,
    last_used: u64,
}

pub struct Loader {
    server_context: String,
    groups: Option<GroupTable>,
    /// Whether any row in `groups` carries a non-zero expiry timestamp.
    has_temp_group_nodes: bool,
    groups_owed: bool,
    groups_sent: bool,
    names_owed: bool,
    names_sent: bool,
    /// The halves of the group table of the refresh cycle in progress; `groups` is swapped in when both are here.
    pending_groups: Option<GroupTable>,
    pending_names: Option<Vec<String>>,
    /// The group-list query failed in this cycle.
    names_failed: bool,
    /// `groups` was built without the group list (see [`Loader::commit_groups`]).
    fallback: bool,
    /// Generation of the current group-table refresh cycle.
    cycle: u64,
    /// Next per-player job generation (monotonic, never 0).
    next_job_gen: u64,
    notes: Vec<String>,
    jobs: BTreeMap<String, Job>,
    published: HashMap<String, Resolved>,
    /// Every online player's current context, as last reported.
    contexts: HashMap<String, Context>,
    /// The loaded rows of every resolved online player, kept so a context change re-resolves without a query.
    cache: HashMap<String, Cached>,
    /// Bounded LRU cache of recently disconnected players' rows & snapshots for tick-0 rejoin publish.
    offline_cache: HashMap<String, OfflineCached>,
    offline_cache_cap: usize,
    lru_clock: u64,
    calc: PrimaryCalc,
}

impl Loader {
    /// A loader defaulting to `parents-by-weight` primary-group calculation.
    pub fn new(server_context: &str) -> Self {
        Self {
            server_context: server_context.to_string(),
            groups: None,
            has_temp_group_nodes: false,
            groups_owed: false,
            groups_sent: false,
            names_owed: false,
            names_sent: false,
            pending_groups: None,
            pending_names: None,
            names_failed: false,
            fallback: false,
            cycle: 0,
            next_job_gen: 1,
            notes: Vec::new(),
            jobs: BTreeMap::new(),
            published: HashMap::new(),
            contexts: HashMap::new(),
            cache: HashMap::new(),
            offline_cache: HashMap::new(),
            offline_cache_cap: DEFAULT_OFFLINE_CACHE_CAP,
            lru_clock: 0,
            calc: PrimaryCalc::default(),
        }
    }

    /// Override the maximum number of disconnected players retained in the offline LRU cache.
    #[cfg(test)]
    pub fn with_offline_cache_cap(mut self, cap: usize) -> Self {
        self.offline_cache_cap = cap;
        self
    }

    /// Use another `primary-group-calculation` (`plugins/perms/config.yml`).
    pub fn with_primary_calc(mut self, calc: PrimaryCalc) -> Self {
        self.calc = calc;
        self
    }

    fn alloc_job_gen(&mut self) -> u64 {
        let generation = self.next_job_gen;
        self.next_job_gen = self.next_job_gen.wrapping_add(1);
        if self.next_job_gen == 0 {
            self.next_job_gen = 1;
        }
        generation
    }

    /// Current group-table cycle generation (tests that hand-build [`Work`]).
    #[cfg(test)]
    pub(crate) fn cycle_gen(&self) -> u64 {
        self.cycle
    }

    /// Current job generation for `uuid`, if a job exists (tests).
    #[cfg(test)]
    pub(crate) fn job_gen(&self, uuid: &str) -> Option<u64> {
        self.jobs.get(uuid).map(|job| job.generation)
    }

    /// Start resolving `uuid` (a join). A job already in flight is kept as it is.
    pub fn request(&mut self, uuid: &str) {
        if self.groups.is_none() {
            self.groups_owed = true;
            self.names_owed = true;
        }
        if !self.jobs.contains_key(uuid) {
            let generation = self.alloc_job_gen();
            self.jobs.insert(uuid.to_string(), Job { player: Part::Owed, user: Part::Owed, generation });
        }
    }

    /// Handle post-write invalidation for one user: if currently online, queue a
    /// fresh-generation DB reload; if offline, evict any retained offline LRU entry
    /// so their next join fetches fresh rows without polluting online `cache`/`published`.
    pub fn refresh_user(&mut self, uuid: &str, online: bool) {
        if online {
            self.request_fresh(uuid);
        } else {
            self.offline_cache.remove(uuid);
        }
    }

    /// Handle a refused `perms::set_player_perms` publish (player went offline
    /// before the async query landed, or snapshot bounds were exceeded): clear
    /// `published` so the next join/refresh is never suppressed as "unchanged",
    /// and drop active online state when the player is offline.
    pub fn publish_refused(&mut self, uuid: &str, still_online: bool) {
        self.published.remove(uuid);
        if !still_online {
            self.jobs.remove(uuid);
            self.cache.remove(uuid);
            self.contexts.remove(uuid);
        }
    }

    /// Start a fresh resolution of `uuid`, discarding any in-flight job: answers
    /// to the discarded generation are dropped as stale on arrival. Used after a
    /// write (and by [`Loader::refresh`]) so a pre-write read can never publish
    /// over the post-write state.
    pub fn request_fresh(&mut self, uuid: &str) {
        if self.groups.is_none() {
            self.groups_owed = true;
            self.names_owed = true;
        }
        let generation = self.alloc_job_gen();
        self.jobs.insert(uuid.to_string(), Job { player: Part::Owed, user: Part::Owed, generation });
    }

    /// The periodic cycle: reload the group table and re-resolve every online player.
    /// Bumping the cycle invalidates every in-flight group-table and player
    /// answer from earlier cycles; the new queries are owed again even if the
    /// previous cycle never answered.
    pub fn refresh(&mut self, online: &[String]) {
        // A new cycle: halves still pending from the last one are dropped, never mixed with this cycle's.
        self.pending_groups = None;
        self.pending_names = None;
        self.names_failed = false;
        self.cycle = self.cycle.wrapping_add(1);
        self.groups_owed = true;
        self.names_owed = true;
        self.groups_sent = false;
        self.names_sent = false;
        for uuid in online {
            self.request_fresh(uuid);
        }
    }

    /// The queries to submit now. Each is marked sent; the caller gives back the ones
    /// the host refuses with [`Loader::requeue`].
    pub fn owed(&mut self) -> Vec<Work> {
        let mut out = Vec::new();
        if self.groups_owed && !self.groups_sent {
            self.groups_owed = false;
            self.groups_sent = true;
            out.push(Work::Groups(self.cycle));
        }
        if self.names_owed && !self.names_sent {
            self.names_owed = false;
            self.names_sent = true;
            out.push(Work::GroupNames(self.cycle));
        }
        for (uuid, job) in self.jobs.iter_mut() {
            if matches!(job.player, Part::Owed) {
                job.player = Part::Sent;
                out.push(Work::Player(uuid.clone(), job.generation));
            }
            if matches!(job.user, Part::Owed) {
                job.user = Part::Sent;
                out.push(Work::User(uuid.clone(), job.generation));
            }
        }
        out
    }

    /// The host refused `work` (too many queries in flight): it is owed again.
    pub fn requeue(&mut self, work: &Work) {
        match work {
            Work::Groups(generation) => {
                if *generation == self.cycle {
                    self.groups_sent = false;
                    self.groups_owed = true;
                }
            }
            Work::GroupNames(generation) => {
                if *generation == self.cycle {
                    self.names_sent = false;
                    self.names_owed = true;
                }
            }
            Work::Player(uuid, generation) => {
                if let Some(job) = self.jobs.get_mut(uuid) {
                    if job.generation == *generation {
                        job.player = Part::Owed;
                    }
                }
            }
            Work::User(uuid, generation) => {
                if let Some(job) = self.jobs.get_mut(uuid) {
                    if job.generation == *generation {
                        job.user = Part::Owed;
                    }
                }
            }
        }
    }

    /// `work` failed for good. A failed group table is retried on the next refresh; a
    /// failed player query drops that player's job, so the last publish stays in place.
    pub fn failed(&mut self, work: &Work) {
        match work {
            Work::Groups(generation) => {
                if *generation == self.cycle {
                    self.groups_sent = false;
                }
            }
            Work::GroupNames(generation) => {
                if *generation == self.cycle {
                    self.names_sent = false;
                    self.names_failed = true;
                    self.commit_groups();
                }
            }
            Work::Player(uuid, generation) | Work::User(uuid, generation) => {
                // A failure of a superseded job must not drop its fresh replacement.
                if self.jobs.get(uuid).is_some_and(|job| job.generation == *generation) {
                    self.jobs.remove(uuid);
                }
            }
        }
    }

    /// Group-table rows answering generation `generation`; stale generations are dropped.
    pub(crate) fn got_groups_gen(&mut self, generation: u64, groups: GroupTable) {
        if generation != self.cycle {
            return;
        }
        self.groups_sent = false;
        self.pending_groups = Some(groups);
        self.commit_groups();
    }

    #[cfg(test)]
    pub fn got_groups(&mut self, groups: GroupTable) {
        let generation = self.cycle;
        self.got_groups_gen(generation, groups);
    }

    /// `SELECT name FROM luckperms_groups` answering generation `generation`; stale dropped.
    pub(crate) fn got_group_names_gen(&mut self, generation: u64, names: Vec<String>) {
        if generation != self.cycle {
            return;
        }
        self.names_sent = false;
        self.pending_names = Some(names);
        self.commit_groups();
    }

    #[cfg(test)]
    pub fn got_group_names(&mut self, names: Vec<String>) {
        let generation = self.cycle;
        self.got_group_names_gen(generation, names);
    }

    /// Swap a new group table in once both halves of one refresh cycle are here, so a table never mixes the rows of
    /// one cycle with the group list of another. Every listed group is loaded (a group with no rows is an empty
    /// holder) and `default` always is; a group named by a user's node but not listed is a
    /// ghost the resolver skips, and permission rows left behind by a deleted group do not make it one.
    ///
    /// If the group-list query failed this cycle, the previous complete table stays (rows and list from one cycle); with
    /// no table at all the groups of the permission rows plus `default` are used so players still resolve, and a note
    /// says ghost filtering is off until the list loads (the next refresh asks again).
    fn commit_groups(&mut self) {
        let Some(rows) = &self.pending_groups else { return };
        if let Some(names) = &self.pending_names {
            let mut table = GroupTable::new();
            for name in names.iter().map(|n| normalize_group(n)).chain(std::iter::once(normalize_group("default"))) {
                table.insert(name.clone(), rows.get(&name).cloned().unwrap_or_default());
            }
            self.has_temp_group_nodes = table.values().flatten().any(|n| n.expiry != 0);
            self.groups = Some(table);
            self.fallback = false;
        } else if self.names_failed {
            // Keep a previous filtering table (its rows and list are from one cycle); otherwise fall back to the
            // groups of the permission rows, refreshed every cycle, so players still resolve.
            if self.groups.is_none() || self.fallback {
                let mut table = rows.clone();
                table.entry(normalize_group("default")).or_default();
                self.has_temp_group_nodes = table.values().flatten().any(|n| n.expiry != 0);
                self.groups = Some(table);
                if !self.fallback {
                    self.notes.push(
                        "the luckperms_groups query failed: ghost-group filtering is off until the group list loads".into(),
                    );
                }
                self.fallback = true;
            }
        } else {
            return;
        }
        self.pending_groups = None;
        self.pending_names = None;
        self.names_failed = false;
    }

    /// Messages for the operator (the guest logs them at error level), oldest first.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// Player-row answer for job generation `generation`; stale generations are dropped.
    pub(crate) fn got_player_gen(&mut self, uuid: &str, generation: u64, primary: Option<String>) {
        if let Some(job) = self.jobs.get_mut(uuid) {
            if job.generation == generation {
                job.player = Part::Done(primary);
            }
        }
    }

    #[cfg(test)]
    pub fn got_player(&mut self, uuid: &str, primary: Option<String>) {
        let generation = self.job_gen(uuid).unwrap_or(0);
        self.got_player_gen(uuid, generation, primary);
    }

    /// User-row answer for job generation `generation`; stale generations are dropped.
    pub(crate) fn got_user_gen(&mut self, uuid: &str, generation: u64, rows: Vec<PermNode>) {
        if let Some(job) = self.jobs.get_mut(uuid) {
            if job.generation == generation {
                job.user = Part::Done(rows);
            }
        }
    }

    #[cfg(test)]
    pub fn got_user(&mut self, uuid: &str, rows: Vec<PermNode>) {
        let generation = self.job_gen(uuid).unwrap_or(0);
        self.got_user_gen(uuid, generation, rows);
    }

    /// The player's current `(world, dimension-type, gamemode)` for every online player, replacing the
    /// last set (a player that left drops out). Nodes scoped to a world or a context are matched against
    /// these; [`Loader::finish`] and [`Loader::rewarm`] read them.
    pub fn set_contexts(&mut self, players: Vec<(String, String, String, String)>) {
        self.contexts = players
            .into_iter()
            .map(|(uuid, world, dimension_type, gamemode)| {
                (uuid, Context { server: self.server_context.clone(), world, dimension_type, gamemode })
            })
            .collect();
    }

    /// Set a single player's `(world, dimension-type, gamemode)` context.
    pub fn set_player_context(&mut self, uuid: &str, world: String, dimension_type: String, gamemode: String) {
        self.contexts.insert(
            uuid.to_string(),
            Context { server: self.server_context.clone(), world, dimension_type, gamemode },
        );
    }

    /// Update an already-tracked player's `(world, dimension-type)`, keeping their cached gamemode.
    /// Returns `false` if no context entry exists yet for `uuid`.
    pub fn update_player_world(&mut self, uuid: &str, world: String, dimension_type: String) -> bool {
        let Some(ctx) = self.contexts.get_mut(uuid) else {
            return false;
        };
        ctx.world = world;
        ctx.dimension_type = dimension_type;
        true
    }

    /// Update an already-tracked player's `gamemode`, keeping their cached world/dimension.
    /// Returns `false` if no context entry exists yet for `uuid`.
    pub fn update_player_gamemode(&mut self, uuid: &str, gamemode: String) -> bool {
        let Some(ctx) = self.contexts.get_mut(uuid) else {
            return false;
        };
        ctx.gamemode = gamemode;
        true
    }

    /// Re-resolve a single player from cached rows if their context changed or a temp node expired.
    pub fn rewarm_player(&mut self, uuid: &str, now: i64) -> Option<Publish> {
        let ctx = self.contexts.get(uuid)?.clone();
        let needs_rewarm = self.cache.get(uuid).is_some_and(|cached| {
            cached.ctx != ctx || cached.next_expiry.is_some_and(|exp| now >= exp)
        });
        if !needs_rewarm {
            return None;
        }
        if let Some(cached) = self.cache.get_mut(uuid) {
            cached.ctx = ctx;
        }
        self.resolve_cached(uuid, now)
    }

    /// Earliest upcoming temporary-node expiry timestamp across all cached players, if any.
    pub fn earliest_cached_expiry(&self) -> Option<i64> {
        self.cache.values().filter_map(|c| c.next_expiry).min()
    }

    /// The context of `uuid`: its last [`Loader::set_contexts`] entry, else the bare server context.
    fn context_of(&self, uuid: &str) -> Context {
        self.contexts.get(uuid).cloned().unwrap_or_else(|| Context::from(self.server_context.as_str()))
    }

    /// Whether [`Loader::finish`] has a job to resolve now (the group table and both parts are in).
    pub fn has_finishable(&self) -> bool {
        self.groups.is_some() && self.jobs.values().any(|job| job.player.is_done() && job.user.is_done())
    }

    /// Resolve every job whose rows are in (once the group table is loaded). Returns the
    /// resolutions that changed; the rest are dropped. `now` is unix seconds.
    pub fn finish(&mut self, now: i64) -> Vec<Publish> {
        if self.groups.is_none() {
            return Vec::new();
        }
        let ready: Vec<String> = self
            .jobs
            .iter()
            .filter(|(_, job)| job.player.is_done() && job.user.is_done())
            .map(|(uuid, _)| uuid.clone())
            .collect();
        let mut out = Vec::new();
        for uuid in ready {
            let Some(job) = self.jobs.remove(&uuid) else { continue };
            let (Part::Done(primary), Part::Done(user)) = (job.player, job.user) else { continue };
            let ctx = self.context_of(&uuid);
            self.offline_cache.remove(&uuid);
            self.cache.insert(uuid.clone(), Cached { primary, user, ctx, next_expiry: None });
            out.extend(self.resolve_cached(&uuid, now));
        }
        out
    }

    /// Re-resolve, from the rows already loaded (no query), every player whose context moved or
    /// whose earliest temporary node expired since their rows were last resolved. Returns the
    /// resolutions that changed.
    pub fn rewarm(&mut self, now: i64) -> Vec<Publish> {
        let due: Vec<String> = self
            .cache
            .iter()
            .filter(|(uuid, cached)| {
                self.contexts.get(*uuid).is_some_and(|ctx| *ctx != cached.ctx)
                    || cached.next_expiry.is_some_and(|exp| now >= exp)
            })
            .map(|(uuid, _)| uuid.clone())
            .collect();
        let mut out = Vec::new();
        for uuid in due {
            if let Some(ctx) = self.contexts.get(&uuid).cloned() {
                if let Some(cached) = self.cache.get_mut(&uuid) {
                    cached.ctx = ctx;
                }
            }
            out.extend(self.resolve_cached(&uuid, now));
        }
        out
    }

    /// Resolve `uuid` from its cached rows in its cached context; `Some` when it differs from the last publish.
    fn resolve_cached(&mut self, uuid: &str, now: i64) -> Option<Publish> {
        let groups = self.groups.as_ref()?;
        let cached = self.cache.get_mut(uuid)?;
        let user_exp = earliest_expiry(cached.user.iter(), now);
        let group_exp = if self.has_temp_group_nodes {
            earliest_expiry(groups.values().flatten(), now)
        } else {
            None
        };
        cached.next_expiry = match (user_exp, group_exp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let resolved = resolve_with(&cached.user, groups, cached.primary.as_deref(), self.calc, &cached.ctx, now);
        if self.published.get(uuid) == Some(&resolved) {
            return None;
        }
        self.published.insert(uuid.to_string(), resolved.clone());
        Some(Publish { uuid: uuid.to_string(), resolved })
    }

    /// Eagerly publish a cached permission snapshot on tick 0 of a player's join while
    /// the async SQL refresh runs in the background.
    ///
    /// Restores the player from the bounded offline LRU cache into the active cache and
    /// re-resolves against the current group table, player context, and timestamp `now`
    /// (falling back to the last resolved snapshot only if the group table is not loaded yet).
    pub fn eager_publish_cached(&mut self, uuid: &str, now: i64) -> Option<Publish> {
        if let Some(entry) = self.offline_cache.remove(uuid) {
            let mut cached = entry.cached;
            cached.ctx = self.context_of(uuid);
            self.cache.insert(uuid.to_string(), cached);
            if self.groups.is_some() {
                return self.resolve_cached(uuid, now);
            }
            if let Some(resolved) = entry.last_resolved {
                self.published.insert(uuid.to_string(), resolved.clone());
                return Some(Publish { uuid: uuid.to_string(), resolved });
            }
            return None;
        }
        if self.cache.contains_key(uuid) && self.groups.is_some() {
            let ctx = self.context_of(uuid);
            if let Some(cached) = self.cache.get_mut(uuid) {
                cached.ctx = ctx;
            }
            return self.resolve_cached(uuid, now);
        }
        None
    }

    /// Number of disconnected players currently retained in the offline LRU cache.
    #[cfg(test)]
    pub fn offline_cache_len(&self) -> usize {
        self.offline_cache.len()
    }

    /// The player left: drop in-flight work and host-publish tracking, but retain their
    /// loaded rows & last snapshot in the bounded offline LRU cache so a reconnect can
    /// publish synchronously on tick 0.
    pub fn forget(&mut self, uuid: &str) {
        self.jobs.remove(uuid);
        let last_resolved = self.published.remove(uuid);
        self.contexts.remove(uuid);
        if let Some(cached) = self.cache.remove(uuid) {
            if self.offline_cache_cap > 0 {
                self.lru_clock = self.lru_clock.wrapping_add(1);
                let tick = self.lru_clock;
                self.offline_cache.insert(
                    uuid.to_string(),
                    OfflineCached { cached, last_resolved, last_used: tick },
                );
                if self.offline_cache.len() > self.offline_cache_cap {
                    if let Some(oldest) = self
                        .offline_cache
                        .iter()
                        .min_by_key(|(_, v)| v.last_used)
                        .map(|(k, _)| k.clone())
                    {
                        self.offline_cache.remove(&oldest);
                    }
                }
            }
        }
    }

    /// Loaded group names, sorted (`/lp` inspection and management).
    pub fn group_names(&self) -> Vec<String> {
        match &self.groups {
            Some(table) => {
                let mut names: Vec<String> = table.keys().cloned().collect();
                names.sort();
                names
            }
            None => Vec::new(),
        }
    }

    /// A clone of the loaded group table (admin tree rendering; command-frequency only).
    pub fn groups_table(&self) -> Option<GroupTable> {
        self.groups.clone()
    }

    /// The loaded rows of one group (admin inspection), if the group table is loaded.
    pub fn group_rows(&self, group: &str) -> Option<&[PermNode]> {
        self.groups.as_ref()?.get(&normalize_group(group)).map(Vec::as_slice)
    }

    /// Whether a group is loaded (`default` always is).
    pub fn group_exists(&self, group: &str) -> bool {
        let name = normalize_group(group);
        name == "default" || self.groups.as_ref().is_some_and(|t| t.contains_key(&name))
    }

    /// The cached user rows of `uuid` (online cache, else the offline LRU), for inspection.
    pub fn user_rows(&self, uuid: &str) -> Option<&[PermNode]> {
        if let Some(cached) = self.cache.get(uuid) {
            return Some(&cached.user);
        }
        self.offline_cache.get(uuid).map(|e| e.cached.user.as_slice())
    }

    /// The last published resolution of `uuid` (online, else the retained offline one).
    pub fn resolved_for(&self, uuid: &str) -> Option<&Resolved> {
        if let Some(resolved) = self.published.get(uuid) {
            return Some(resolved);
        }
        self.offline_cache.get(uuid).and_then(|e| e.last_resolved.as_ref())
    }

    /// Whether `uuid` has both cached rows and a resolution to inspect.
    ///
    /// False on every cache miss: never loaded, load still in flight, evicted
    /// from the offline LRU by an offline write ([`Loader::refresh_user`]), or
    /// a publish was refused. Inspection commands must say "not loaded" on a
    /// miss instead of rendering the empty defaults as a real result.
    pub fn user_loaded(&self, uuid: &str) -> bool {
        self.user_rows(uuid).is_some() && self.resolved_for(uuid).is_some()
    }

    /// The context `uuid` currently resolves in (admin inspection).
    pub fn context_for(&self, uuid: &str) -> Context {
        self.context_of(uuid)
    }

    /// Whether work is still owed or in flight (the poll keeps running while true). A job
    /// that waits only for the group table counts as idle, since no query is pending.
    pub fn busy(&self) -> bool {
        self.groups_owed
            || self.groups_sent
            || self.names_owed
            || self.names_sent
            || self.jobs.values().any(|job| job.player.is_pending() || job.user.is_pending())
    }
}

/// One cell of a result row, as the host hands it over.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
}

fn cell(row: &[Cell], i: usize) -> &Cell {
    const NULL: Cell = Cell::Null;
    row.get(i).unwrap_or(&NULL)
}

fn text(c: &Cell) -> String {
    match c {
        Cell::Null => String::new(),
        Cell::Int(i) => i.to_string(),
        Cell::Real(f) => f.to_string(),
        Cell::Text(s) => s.clone(),
        Cell::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

fn earliest_expiry<'a>(rows: impl Iterator<Item = &'a PermNode>, now: i64) -> Option<i64> {
    rows.filter_map(|n| (n.expiry > now).then_some(n.expiry)).min()
}

fn int(c: &Cell) -> i64 {
    match c {
        Cell::Int(i) => *i,
        Cell::Real(f) => *f as i64,
        Cell::Text(s) => s.trim().parse().unwrap_or(0),
        Cell::Null | Cell::Bytes(_) => 0,
    }
}

fn bool_cell(c: &Cell) -> bool {
    match c {
        Cell::Int(i) => *i != 0,
        Cell::Real(f) => *f != 0.0,
        Cell::Text(s) => {
            let t = s.trim();
            if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("t") {
                true
            } else if t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("f") || t.is_empty() {
                false
            } else {
                t.parse::<i64>().is_ok_and(|i| i != 0)
            }
        }
        Cell::Bytes(b) => b.iter().any(|&x| x != 0),
        Cell::Null => false,
    }
}

/// One permission row from columns `at..at + 6`: permission, value, server, world, expiry, contexts.
fn node(row: &[Cell], at: usize) -> PermNode {
    PermNode::new(
        text(cell(row, at)),
        bool_cell(cell(row, at + 1)),
        &text(cell(row, at + 2)),
        &text(cell(row, at + 3)),
        int(cell(row, at + 4)),
        &text(cell(row, at + 5)),
    )
}

/// `SELECT username, primary_group FROM luckperms_players`: the primary group of the first row, `None` when there is none.
pub fn parse_player(rows: &[Vec<Cell>]) -> Option<String> {
    rows.first().map(|row| text(cell(row, 1)))
}

/// `SELECT permission, value, server, world, expiry, contexts FROM luckperms_user_permissions`.
pub fn parse_user(rows: &[Vec<Cell>]) -> Vec<PermNode> {
    rows.iter().map(|row| node(row, 0)).collect()
}

/// `SELECT name FROM luckperms_groups`: the loaded group names, lowercase.
pub fn parse_group_names(rows: &[Vec<Cell>]) -> Vec<String> {
    rows.iter().map(|row| normalize_group(&text(cell(row, 0)))).collect()
}

/// `SELECT name, permission, value, server, world, expiry, contexts FROM luckperms_group_permissions`,
/// keyed by normalized group name.
pub fn parse_groups(rows: &[Vec<Cell>]) -> GroupTable {
    let mut table = GroupTable::new();
    for row in rows {
        table.entry(normalize_group(&text(cell(row, 0)))).or_default().push(node(row, 1));
    }
    table
}

/// The dashed and the undashed spelling of a UUID (`luckperms_*` stores either).
/// `None` when `id` is not a UUID, so the caller can refuse it.
pub fn uuid_forms(id: &str) -> Option<String> {
    let simple: String = id.chars().filter(|c| *c != '-').collect::<String>().to_ascii_lowercase();
    if simple.len() != 32 || !simple.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &simple[0..8],
        &simple[8..12],
        &simple[12..16],
        &simple[16..20],
        &simple[20..32]
    ))
}

/// The undashed spelling of a dashed UUID (`uuid_forms`'s second form).
pub fn undashed(dashed: &str) -> String {
    dashed.replace('-', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn user(permission: &str, value: i64) -> Vec<Cell> {
        vec![
            Cell::Text(permission.into()),
            Cell::Int(value),
            Cell::Text("global".into()),
            Cell::Text("global".into()),
            Cell::Int(0),
            Cell::Text("{}".into()),
        ]
    }

    fn group(name: &str, permission: &str, value: i64) -> Vec<Cell> {
        let mut row = vec![Cell::Text(name.into())];
        row.extend(user(permission, value));
        row
    }

    #[test]
    fn uuid_forms_accept_dashed_and_undashed() {
        assert_eq!(uuid_forms(ALICE).as_deref(), Some(ALICE));
        assert_eq!(uuid_forms("123E4567E89B12D3A456426614174000").as_deref(), Some(ALICE));
        assert_eq!(undashed(ALICE), "123e4567e89b12d3a456426614174000");
        assert_eq!(uuid_forms("NobodyOnline"), None);
    }

    #[test]
    fn parse_groups_normalizes_names_and_keeps_row_order() {
        let rows = vec![group("Staff", "meetups.staff", 1), group("staff", "weight.10", 1), group("", "x", 0)];
        let table = parse_groups(&rows);
        assert_eq!(table["staff"].len(), 2);
        assert_eq!(table["staff"][0].permission, "meetups.staff");
        assert!(table["default"][0].value == false);
    }

    #[test]
    fn parse_player_absent_is_none_present_reads_the_group() {
        assert_eq!(parse_player(&[]), None);
        let row = vec![Cell::Text("Alice".into()), Cell::Text("mod".into())];
        assert_eq!(parse_player(&[row]).as_deref(), Some("mod"));
    }

    #[test]
    fn parse_user_reads_bool_and_expiry_columns() {
        let rows = vec![user("meetups.vote", 1), user("meetups.host", 0)];
        let nodes = parse_user(&rows);
        assert!(nodes[0].value);
        assert!(!nodes[1].value);
        assert_eq!(nodes[0].expiry, 0);
    }

    /// Drive a whole join: owed queries, their answers, and the publish.
    #[test]
    fn join_resolves_only_after_groups_and_rows_arrive() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        let owed = loader.owed();
        assert_eq!(owed, vec![Work::Groups(0), Work::GroupNames(0), Work::Player(ALICE.into(), 1), Work::User(ALICE.into(), 1)]);
        assert!(loader.owed().is_empty(), "nothing is owed twice");

        loader.got_player(ALICE, Some("mod".into()));
        loader.got_user(ALICE, parse_user(&[user("meetups.vote", 1), user("group.mod", 1)]));
        assert!(loader.finish(0).is_empty(), "waits for the group table");

        loader.got_groups(parse_groups(&[group("mod", "weight.5", 1), group("mod", "meetups.staff", 1)]));
        loader.got_group_names(vec!["mod".into()]);
        let publish = loader.finish(0);
        assert_eq!(publish.len(), 1);
        assert_eq!(publish[0].uuid, ALICE);
        assert_eq!(publish[0].resolved.primary_group, "mod");
        assert_eq!(publish[0].resolved.weight, 5);
        assert_eq!(publish[0].resolved.get("meetups.staff"), Some(true));
        assert!(!loader.busy());
    }

    #[test]
    fn stale_generation_answers_are_dropped_never_published() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        let _ = loader.owed();
        let old_cycle = loader.cycle_gen();
        let old_job = loader.job_gen(ALICE).unwrap();
        // A refresh (periodic / post-write) supersedes everything in flight.
        loader.refresh(&[ALICE.to_string()]);
        loader.owed();
        loader.got_groups_gen(old_cycle, parse_groups(&[group("mod", "stale.perm", 1)]));
        loader.got_group_names_gen(old_cycle, vec!["mod".into()]);
        loader.got_player_gen(ALICE, old_job, Some("mod".into()));
        loader.got_user_gen(ALICE, old_job, parse_user(&[user("stale.perm", 1), user("group.mod", 1)]));
        assert!(loader.finish(0).is_empty(), "stale answers must not publish");
        assert!(loader.groups.is_none(), "stale group halves must not commit");
        assert!(loader.busy(), "the fresh cycle is still owed its answers");

        let generation = loader.job_gen(ALICE).unwrap();
        loader.got_groups_gen(loader.cycle_gen(), parse_groups(&[group("mod", "fresh.perm", 1)]));
        loader.got_group_names_gen(loader.cycle_gen(), vec!["mod".into()]);
        loader.got_player_gen(ALICE, generation, Some("mod".into()));
        loader.got_user_gen(ALICE, generation, parse_user(&[user("fresh.perm", 1), user("group.mod", 1)]));
        let publish = loader.finish(0);
        assert_eq!(publish.len(), 1);
        assert_eq!(publish[0].resolved.get("fresh.perm"), Some(true));
        assert_eq!(publish[0].resolved.get("stale.perm"), None);

        // request_fresh after a write: a late pre-write answer cannot overwrite.
        loader.request(ALICE);
        loader.owed();
        let pre_write = loader.job_gen(ALICE).unwrap();
        loader.got_player_gen(ALICE, pre_write, Some("mod".into()));
        loader.request_fresh(ALICE);
        loader.got_user_gen(ALICE, pre_write, parse_user(&[user("stale.perm", 1)]));
        assert!(loader.finish(0).is_empty(), "pre-write user rows are dropped, fresh job still owed");
    }

    #[test]
    fn unchanged_refresh_publishes_nothing() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("a.b", 1)]));
        assert_eq!(loader.finish(0).len(), 1);

        loader.refresh(&[ALICE.to_string()]);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("a.b", 1)]));
        assert!(loader.finish(0).is_empty(), "the same resolution is not re-sent");

        loader.refresh(&[ALICE.to_string()]);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("a.b", 0)]));
        assert_eq!(loader.finish(0).len(), 1, "a changed verdict is published");
    }

    #[test]
    fn a_refused_query_is_owed_again_and_a_failed_one_drops_the_job() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        let owed = loader.owed();
        for work in &owed {
            loader.requeue(work);
        }
        assert_eq!(loader.owed(), owed, "requeued work is handed out again");

        loader.failed(&Work::Player(ALICE.into(), loader.job_gen(ALICE).unwrap_or(0)));
        assert!(!loader.busy() || loader.owed().is_empty());
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_user(ALICE, Vec::new());
        assert!(loader.finish(0).is_empty(), "the failed job published nothing");
    }

    fn scoped_user(permission: &str, value: i64, world: &str) -> Vec<Cell> {
        let mut row = user(permission, value);
        row[3] = Cell::Text(world.into());
        row
    }

    /// R6-79 end to end: the loaded rows are re-resolved in place when the player's world changes, so a
    /// world-scoped deny flips on and off with the player's world and no query is owed for it.
    #[test]
    fn a_world_change_re_resolves_from_the_cached_rows() {
        let mut loader = Loader::new("meetups");
        let ctx = |world: &str, dim: &str| vec![(ALICE.to_string(), world.to_string(), dim.to_string(), "survival".to_string())];
        loader.set_contexts(ctx("world", "normal"));
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(
            ALICE,
            parse_user(&[user("fly", 1), scoped_user("fly", 0, "world_nether"), scoped_user("hell", 1, "world_nether")]),
        );
        let first = loader.finish(0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].resolved.get("fly"), Some(true));
        assert_eq!(first[0].resolved.get("hell"), None);

        assert!(loader.rewarm(0).is_empty(), "same context: nothing to do");
        loader.set_contexts(ctx("world_nether", "nether"));
        let moved = loader.rewarm(0);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].resolved.get("fly"), Some(false), "the nether deny applies now");
        assert_eq!(moved[0].resolved.get("hell"), Some(true));
        assert!(loader.owed().is_empty(), "no query for a context change");
        assert!(loader.rewarm(0).is_empty(), "and it is not published twice");

        loader.set_contexts(ctx("world", "normal"));
        let back = loader.rewarm(0);
        assert_eq!(back[0].resolved.get("fly"), Some(true));
        assert_eq!(back[0].resolved.get("hell"), None);
    }

    /// Only groups listed in `luckperms_groups` plus `default` are loaded: rows left behind by a deleted group do
    /// not make it loaded, a listed group with no rows is an empty holder, and the table waits for both queries.
    #[test]
    fn only_listed_groups_and_default_are_loaded() {
        let mut loader = Loader::new("meetups");
        loader.got_groups(parse_groups(&[group("old", "a.b", 1), group("vip", "c.d", 1)]));
        assert!(loader.groups.is_none(), "the permission rows alone are not the table");
        loader.got_group_names(vec!["vip".into(), "Empty".into()]);
        let table = loader.groups.as_ref().expect("both halves are in");
        let mut names: Vec<&str> = table.keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["default", "empty", "vip"]);
        assert_eq!(table["vip"].len(), 1);
    }

    /// Resolve ALICE (group `vip`, stored primary `vip`) against the group table the loader holds.
    fn alice_publish(loader: &mut Loader) -> Option<Resolved> {
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, Some("vip".into()));
        loader.got_user(ALICE, parse_user(&[user("group.vip", 1)]));
        loader.finish(0).into_iter().next().map(|p| p.resolved)
    }

    /// A refused or failed `luckperms_groups` query must not leave every player unresolved: the table falls back to the
    /// groups of the permission rows plus `default`, and the operator is told ghost filtering is off.
    #[test]
    fn a_failed_group_list_still_resolves_players() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[group("vip", "from.vip", 1)]));
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        let resolved = alice_publish(&mut loader).expect("resolved without the group list");
        assert_eq!(resolved.get("from.vip"), Some(true));
        assert_eq!(loader.take_notes().len(), 1, "one error note");
        assert!(loader.take_notes().is_empty());
    }

    /// The failure may come before the rows do; and the next cycle's answer switches filtering on.
    #[test]
    fn the_group_list_answering_later_switches_ghost_filtering_on() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        assert!(loader.groups.is_none(), "nothing to build from yet");
        let rows = || parse_groups(&[group("ghost", "weight.50", 1), group("vip", "weight.5", 1), group("vip", "from.vip", 1)]);
        loader.got_groups(rows());
        // Fallback: the ghost has rows, so it counts as loaded and its weight makes it the published primary.
        loader.got_player(ALICE, Some("vip".into()));
        loader.got_user(ALICE, parse_user(&[user("group.vip", 1), user("group.ghost", 1)]));
        assert_eq!(loader.finish(0)[0].resolved.primary_group, "ghost");

        loader.refresh(&[ALICE.to_string()]);
        loader.owed();
        loader.got_groups(rows());
        loader.got_group_names(vec!["vip".into()]);
        loader.got_player(ALICE, Some("vip".into()));
        loader.got_user(ALICE, parse_user(&[user("group.vip", 1), user("group.ghost", 1)]));
        assert_eq!(loader.finish(0)[0].resolved.primary_group, "vip", "the ghost is skipped now");
    }

    /// A table is swapped in only when both halves of one cycle are here: a group created between cycles (`/lp
    /// creategroup`) is loaded after one full refresh, and a failed list on a refresh keeps the previous complete
    /// table instead of mixing stale names with fresh rows.
    #[test]
    fn the_table_swaps_in_per_cycle() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[group("vip", "a.b", 1)]));
        loader.got_group_names(vec!["vip".into()]);
        let keys = |l: &Loader| {
            let mut k: Vec<String> = l.groups.as_ref().expect("a table").keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(keys(&loader), ["default", "vip"]);

        // Cycle 2: `newg` was created; its rows arrive first. The old table stays until the list answers.
        loader.refresh(&[]);
        loader.owed();
        loader.got_groups(parse_groups(&[group("vip", "a.b", 1), group("newg", "c.d", 1)]));
        assert_eq!(keys(&loader), ["default", "vip"], "half a cycle does not change the table");
        loader.got_group_names(vec!["vip".into(), "newg".into()]);
        assert_eq!(keys(&loader), ["default", "newg", "vip"], "one full refresh loads the new group");

        // Cycle 3: the list fails. The complete table of cycle 2 stays, with its own rows.
        loader.refresh(&[]);
        loader.owed();
        loader.got_groups(parse_groups(&[group("vip", "a.b", 1), group("other", "e.f", 1)]));
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        assert_eq!(keys(&loader), ["default", "newg", "vip"], "no fresh rows mixed with stale names");
        assert!(loader.take_notes().is_empty(), "filtering was on, so there is nothing to warn about");
    }

    fn table_keys(loader: &Loader) -> Option<Vec<String>> {
        loader.groups.as_ref().map(|t| {
            let mut keys: Vec<String> = t.keys().cloned().collect();
            keys.sort();
            keys
        })
    }

    /// The fallback table is rebuilt from every cycle's rows (not frozen at the first), and warns once.
    #[test]
    fn a_fallback_table_follows_each_cycles_rows() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[group("a1", "x.y", 1)]));
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        assert_eq!(table_keys(&loader).unwrap(), ["a1", "default"]);
        assert_eq!(loader.take_notes().len(), 1);

        loader.refresh(&[]);
        loader.owed();
        loader.got_groups(parse_groups(&[group("b1", "x.y", 1)]));
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        assert_eq!(table_keys(&loader).unwrap(), ["b1", "default"], "cycle 2's rows, not cycle 1's");
        assert!(loader.take_notes().is_empty(), "one warning, not one per cycle");
    }

    /// `refresh()` starts a clean cycle: halves, and a failure flag, left over from the last one never reach it.
    #[test]
    fn refresh_drops_the_halves_and_the_failure_of_the_previous_cycle() {
        let rows = || parse_groups(&[group("vip", "x.y", 1)]);
        // Stale names (the rows never came) are not paired with the next cycle's rows.
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_group_names(vec!["vip".into()]);
        loader.refresh(&[]);
        loader.got_groups(rows());
        assert!(loader.groups.is_none(), "stale names built a table");
        // Stale rows (the list never came) are not paired with the next cycle's names.
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(rows());
        loader.refresh(&[]);
        loader.got_group_names(vec!["vip".into()]);
        assert!(loader.groups.is_none(), "stale rows built a table");
        // A failure from the last cycle is not this cycle's: rows alone wait for the list.
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        loader.refresh(&[]);
        loader.got_groups(rows());
        assert!(loader.groups.is_none(), "a stale failure flag forced the fallback");
        loader.got_group_names(vec!["vip".into()]);
        assert_eq!(table_keys(&loader).unwrap(), ["default", "vip"]);
    }

    /// The list fails before the rows arrive, in two cycles in a row: each still builds its fallback from the rows.
    #[test]
    fn a_list_failing_before_the_rows_arrive_still_falls_back_each_cycle() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        assert!(loader.groups.is_none(), "no rows yet");
        loader.got_groups(parse_groups(&[group("a1", "x.y", 1)]));
        assert_eq!(table_keys(&loader).unwrap(), ["a1", "default"]);

        loader.refresh(&[]);
        loader.owed();
        loader.failed(&Work::GroupNames(loader.cycle_gen()));
        loader.got_groups(parse_groups(&[group("b1", "x.y", 1)]));
        assert_eq!(table_keys(&loader).unwrap(), ["b1", "default"]);
    }

    #[test]
    fn forget_drops_the_job_and_its_last_publish() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, Vec::new());
        assert_eq!(loader.finish(0).len(), 1);
        loader.forget(ALICE);
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, Vec::new());
        assert_eq!(loader.finish(0).len(), 1, "a rejoin publishes again");
    }

    fn temp_user(permission: &str, value: i64, expiry: i64) -> Vec<Cell> {
        let mut row = user(permission, value);
        row[4] = Cell::Int(expiry);
        row
    }

    fn temp_group(name: &str, permission: &str, value: i64, expiry: i64) -> Vec<Cell> {
        let mut row = vec![Cell::Text(name.into())];
        row.extend(temp_user(permission, value, expiry));
        row
    }

    #[test]
    fn temporary_user_nodes_expire_promptly_on_rewarm_without_queries() {
        let mut loader = Loader::new("meetups");
        let mut nether_temp = temp_user("nether.perk", 1, 150);
        nether_temp[3] = Cell::Text("world_nether".into());
        loader.set_contexts(vec![(ALICE.into(), "world".into(), "normal".into(), "survival".into())]);
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(
            ALICE,
            parse_user(&[user("perm.stay", 1), temp_user("temp.first", 1, 100), nether_temp, temp_user("temp.second", 1, 200)]),
        );
        let initial = loader.finish(50);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].resolved.get("temp.first"), Some(true));
        assert_eq!(initial[0].resolved.get("temp.second"), Some(true));

        assert!(loader.rewarm(99).is_empty(), "not expired yet");
        let at_100 = loader.rewarm(100);
        assert_eq!(at_100.len(), 1, "first temporary node expired");
        assert_eq!(at_100[0].resolved.get("temp.first"), None);
        assert_eq!(at_100[0].resolved.get("temp.second"), Some(true));
        assert_eq!(at_100[0].resolved.get("perm.stay"), Some(true));
        assert!(loader.owed().is_empty(), "no query needed for expiry");

        // Non-matching context expiry at 150 advances next_expiry without re-publishing.
        assert!(loader.rewarm(150).is_empty());
        assert!(loader.rewarm(199).is_empty());

        let at_200 = loader.rewarm(200);
        assert_eq!(at_200.len(), 1, "second temporary node expired");
        assert_eq!(at_200[0].resolved.get("temp.second"), None);
        assert!(loader.rewarm(250).is_empty(), "no further expiries");
    }

    #[test]
    fn temporary_group_nodes_expire_promptly_on_rewarm() {
        let mut loader = Loader::new("meetups");
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[
            temp_group("vip", "event.perk", 1, 300),
            temp_group("vip", "weight.50", 1, 300),
            group("vip", "vip.stay", 1),
        ]));
        loader.got_group_names(vec!["vip".into()]);
        loader.got_player(ALICE, Some("vip".into()));
        loader.got_user(ALICE, parse_user(&[user("group.vip", 1)]));

        let initial = loader.finish(100);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].resolved.get("event.perk"), Some(true));
        assert_eq!(initial[0].resolved.weight, 50);

        assert!(loader.rewarm(299).is_empty());
        let at_300 = loader.rewarm(300);
        assert_eq!(at_300.len(), 1);
        assert_eq!(at_300[0].resolved.get("event.perk"), None);
        assert_eq!(at_300[0].resolved.get("vip.stay"), Some(true));
        assert_eq!(at_300[0].resolved.weight, 0);
    }

    #[test]
    fn parse_user_handles_text_and_bit_boolean_cells() {
        let row = |perm: &str, val: Cell| {
            vec![
                Cell::Text(perm.into()),
                val,
                Cell::Text("global".into()),
                Cell::Text("global".into()),
                Cell::Int(0),
                Cell::Text("{}".into()),
            ]
        };
        let nodes = parse_user(&[
            row("a", Cell::Text("true".into())),
            row("b", Cell::Text("false".into())),
            row("c", Cell::Text("1".into())),
            row("d", Cell::Bytes(vec![1])),
            row("e", Cell::Bytes(vec![0])),
            row("f", Cell::Null),
        ]);
        let vals: Vec<bool> = nodes.iter().map(|n| n.value).collect();
        assert_eq!(vals, vec![true, false, true, true, false, false]);
    }

    #[test]
    fn config_parse_supports_defaults_aliases_and_clamping() {
        assert_eq!(Config::parse("{}").unwrap(), Config::default());
        let cfg = Config::parse(
            "server-context: ' meetups '\nrefresh-secs: 0\nprimary-group-calculation: all-parents-by-weight\n",
        )
        .unwrap();
        assert_eq!(cfg.server_context, "meetups");
        assert_eq!(cfg.refresh_secs, 1);
        assert_eq!(cfg.primary_calc, PrimaryCalc::AllParentsByWeight);

        let alias = Config::parse(
            "server: uhc\nrefresh_secs: 99999\nprimary_group_calculation: stored\n",
        )
        .unwrap();
        assert_eq!(alias.server_context, "uhc");
        assert_eq!(alias.refresh_secs, 3600);
        assert_eq!(alias.primary_calc, PrimaryCalc::Stored);

        assert!(Config::parse("server: [unclosed").is_err());
    }

    #[test]
    fn event_driven_world_and_gamemode_rewarm_single_player() {
        let mut loader = Loader::new("meetups");
        loader.set_player_context(ALICE, "world".into(), "overworld".into(), "survival".into());
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(
            ALICE,
            parse_user(&[
                vec![Cell::Text("nether.fly".into()), Cell::Int(1), Cell::Text("global".into()), Cell::Text("world_nether".into()), Cell::Int(0), Cell::Text("{}".into())],
                vec![Cell::Text("creative.wand".into()), Cell::Int(1), Cell::Text("global".into()), Cell::Text("global".into()), Cell::Int(0), Cell::Text(r#"{"gamemode":"creative"}"#.into())],
            ]),
        );
        let init = loader.finish(0);
        assert_eq!(init.len(), 1);
        assert_eq!(init[0].resolved.get("nether.fly"), None);
        assert_eq!(init[0].resolved.get("creative.wand"), None);

        // DimensionChange to world_nether publishes nether.fly without re-querying.
        assert!(loader.update_player_world(ALICE, "world_nether".into(), "nether".into()));
        let pub1 = loader.rewarm_player(ALICE, 0).expect("world change should publish");
        assert_eq!(pub1.resolved.get("nether.fly"), Some(true));
        assert_eq!(pub1.resolved.get("creative.wand"), None);
        assert!(loader.rewarm_player(ALICE, 0).is_none(), "no-op rewarm returns None");

        // GameModeChange to creative publishes both nether.fly and creative.wand.
        assert!(loader.update_player_gamemode(ALICE, "creative".into()));
        let pub2 = loader.rewarm_player(ALICE, 0).expect("gamemode change should publish");
        assert_eq!(pub2.resolved.get("nether.fly"), Some(true));
        assert_eq!(pub2.resolved.get("creative.wand"), Some(true));
    }

    #[test]
    fn disconnect_retains_bounded_lru_and_rejoin_publishes_synchronously() {
        let bob = "223e4567-e89b-12d3-a456-426614174000";
        let carol = "323e4567-e89b-12d3-a456-426614174000";
        let mut loader = Loader::new("uhc").with_offline_cache_cap(2);
        loader.set_player_context(ALICE, "lobby".into(), "normal".into(), "adventure".into());
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[group("mvp", "uhc.donor.join", 1)]));
        loader.got_group_names(vec!["mvp".into()]);
        loader.got_player(ALICE, Some("mvp".into()));
        loader.got_user(ALICE, parse_user(&[user("group.mvp", 1), temp_user("temp.perk", 1, 200)]));
        let init = loader.finish(100);
        assert_eq!(init.len(), 1);
        assert_eq!(init[0].resolved.get("uhc.donor.join"), Some(true));
        assert_eq!(init[0].resolved.get("temp.perk"), Some(true));

        // Disconnect moves ALICE into the offline LRU cache; rewarm does not touch offline players.
        loader.forget(ALICE);
        assert_eq!(loader.offline_cache_len(), 1);
        assert!(loader.rewarm(250).is_empty(), "offline player is not rewarmed");

        // Reconnect at t=250 (after temp.perk expired): tick-0 eager publish drops expired node immediately.
        loader.set_player_context(ALICE, "lobby".into(), "normal".into(), "adventure".into());
        let eager = loader.eager_publish_cached(ALICE, 250).expect("tick-0 cached publish");
        assert_eq!(eager.uuid, ALICE);
        assert_eq!(eager.resolved.get("uhc.donor.join"), Some(true));
        assert_eq!(eager.resolved.get("temp.perk"), None);
        assert_eq!(loader.offline_cache_len(), 0);

        // Background SQL refresh with unchanged data does not emit a duplicate snapshot.
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, Some("mvp".into()));
        loader.got_user(ALICE, parse_user(&[user("group.mvp", 1), temp_user("temp.perk", 1, 200)]));
        assert!(loader.finish(250).is_empty(), "unchanged background SQL does not republish");

        // Background SQL refresh with a newly granted permission DOES publish the diff.
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, Some("mvp".into()));
        loader.got_user(ALICE, parse_user(&[user("group.mvp", 1), user("uhc.staff", 1)]));
        let updated = loader.finish(251);
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].resolved.get("uhc.staff"), Some(true));

        // Bounded LRU cap (2): disconnecting ALICE, BOB, CAROL evicts ALICE (oldest).
        for uuid in [bob, carol] {
            loader.request(uuid);
            loader.owed();
            loader.got_player(uuid, None);
            loader.got_user(uuid, Vec::new());
            assert_eq!(loader.finish(252).len(), 1);
        }
        loader.forget(ALICE);
        loader.forget(bob);
        loader.forget(carol);
        assert_eq!(loader.offline_cache_len(), 2);
        assert!(loader.eager_publish_cached(ALICE, 253).is_none(), "oldest LRU entry evicted");
        assert!(loader.eager_publish_cached(bob, 253).is_some(), "recent entry retained");
        assert!(loader.eager_publish_cached(carol, 253).is_some(), "newest entry retained");
    }

    #[test]
    fn offline_write_evicts_lru_without_poisoning_online_cache_or_published() {
        let bob = "223e4567-e89b-12d3-a456-426614174000";
        let mut loader = Loader::new("lobby");

        // Load groups and bring ALICE online, then disconnect her so she sits in offline_cache.
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(parse_groups(&[group("vip", "app.vip", 1)]));
        loader.got_group_names(vec!["vip".into()]);
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("app.base", 1)]));
        assert_eq!(loader.finish(10).len(), 1);
        loader.forget(ALICE);
        assert_eq!(loader.offline_cache_len(), 1);

        assert!(loader.user_loaded(ALICE), "retained loaded rows resolve as inspectable");

        // Offline write on previously seen ALICE: must evict offline_cache and queue NO query.
        loader.refresh_user(ALICE, false);
        assert_eq!(loader.offline_cache_len(), 0);
        assert!(loader.owed().is_empty(), "offline write must not queue a DB fetch");
        assert!(loader.resolved_for(ALICE).is_none());
        assert!(loader.user_rows(ALICE).is_none());
        assert!(!loader.user_loaded(ALICE), "evicted after an offline write: inspection must report a miss, not empty data");

        // Offline write on never-seen BOB: must not pollute published/cache or queue a query.
        loader.refresh_user(BOB_UUID, false);
        assert!(loader.owed().is_empty());
        assert!(loader.resolved_for(BOB_UUID).is_none());
        assert!(loader.user_rows(BOB_UUID).is_none());
        assert!(!loader.user_loaded(BOB_UUID), "never-seen offline target is a cache miss");

        // When ALICE later rejoins, there is no stale tick-0 snapshot, and the DB load publishes
        // her newly written permission.
        assert!(loader.eager_publish_cached(ALICE, 20).is_none());
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, Some("vip".into()));
        loader.got_user(ALICE, parse_user(&[user("group.vip", 1), user("app.new", 1)]));
        let published = loader.finish(20);
        assert_eq!(published.len(), 1, "rejoining player must publish updated permissions");
        assert_eq!(published[0].uuid, ALICE);
        assert_eq!(published[0].resolved.get("app.vip"), Some(true));
        assert_eq!(published[0].resolved.get("app.new"), Some(true));

        // When never-seen BOB later joins, his updated permissions publish cleanly.
        loader.request(bob);
        loader.owed();
        loader.got_player(bob, Some("vip".into()));
        loader.got_user(bob, parse_user(&[user("group.vip", 1)]));
        let bob_pub = loader.finish(21);
        assert_eq!(bob_pub.len(), 1);
        assert_eq!(bob_pub[0].resolved.get("app.vip"), Some(true));
    }

    const BOB_UUID: &str = "223e4567-e89b-12d3-a456-426614174000";

    #[test]
    fn refused_publish_clears_published_and_offline_cache_state() {
        let mut loader = Loader::new("lobby");
        loader.set_player_context(ALICE, "world".into(), "normal".into(), "survival".into());
        loader.request(ALICE);
        loader.owed();
        loader.got_groups(GroupTable::new());
        loader.got_group_names(Vec::new());
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("app.play", 1)]));
        let first = loader.finish(10);
        assert_eq!(first.len(), 1);

        // Host refused the snapshot because ALICE disconnected before finish() landed.
        loader.publish_refused(ALICE, false);
        assert!(loader.resolved_for(ALICE).is_none(), "published must be cleared on refusal");
        assert!(loader.user_rows(ALICE).is_none(), "offline player must be dropped from active cache");
        assert_eq!(loader.offline_cache_len(), 0, "refused snapshot must not enter offline LRU");

        // When ALICE later joins with the exact same rows, finish() MUST publish again.
        loader.request(ALICE);
        loader.owed();
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("app.play", 1)]));
        let second = loader.finish(11);
        assert_eq!(second.len(), 1, "rejoin after refused publish must not be suppressed");
        assert_eq!(second[0].resolved.get("app.play"), Some(true));

        // Online refusal (e.g. bounds exceeded): clears `published` while keeping active cache
        // so the next refresh retries publishing even if rows are unchanged.
        loader.publish_refused(ALICE, true);
        assert!(loader.resolved_for(ALICE).is_none());
        assert!(loader.user_rows(ALICE).is_some());
        assert!(!loader.user_loaded(ALICE), "rows without a resolution are not inspectable as a result yet");
        loader.request_fresh(ALICE);
        loader.owed();
        loader.got_player(ALICE, None);
        loader.got_user(ALICE, parse_user(&[user("app.play", 1)]));
        assert_eq!(loader.finish(12).len(), 1, "retry after online refusal must publish");
    }
}
