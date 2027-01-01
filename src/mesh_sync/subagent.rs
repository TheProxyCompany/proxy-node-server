use rusqlite::OptionalExtension;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Subagent {
    HabitFiring,
    Spawned,
}

pub fn ancestors_open(
    conn: &rusqlite::Connection,
    parent: Option<&str>,
    mut closing: impl FnMut(&str) -> bool,
) -> rusqlite::Result<bool> {
    let mut query = conn.prepare_cached("WITH RECURSIVE chain(id) AS (
        SELECT ?1 UNION SELECT c.parent_id FROM conversations c JOIN chain ON c.id=chain.id
        WHERE c.parent_id IS NOT NULL)
        SELECT c.id, c.parent_id IS NULL, c.archived != 0 AND
            (CASE WHEN json_valid(c.metadata) THEN json_extract(c.metadata,'$.archive_scope') END IS NOT 'finished_child')
        FROM chain LEFT JOIN conversations c ON c.id=chain.id")?;
    let mut rows = query.query([parent])?;
    let mut reached_root = false;
    while let Some(row) = rows.next()? {
        let Some(id) = row.get_ref(0)?.as_str().ok() else {
            return Ok(false);
        };
        if row.get::<_, bool>(2)? || closing(id) {
            return Ok(false);
        }
        reached_root |= row.get::<_, bool>(1)?;
    }
    Ok(reached_root)
}

pub fn habit_firing(child: &str) -> bool {
    let slug = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    if child
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    if let Some(parts) = child.strip_prefix("habit:") {
        let mut parts = parts.splitn(3, ':');
        return parts.next().is_some_and(slug)
            && parts.next().is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            })
            && parts.next().is_none_or(|suffix| !suffix.is_empty());
    }
    child
        .strip_prefix("habit-")
        .and_then(|s| s.rsplit_once('-'))
        .is_some_and(|(name, hash)| {
            slug(name) && hash.len() == 12 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

pub fn is_habit_lane_path(path: &Path) -> bool {
    path.ancestors()
        .take_while(|dir| !dir.ends_with("children"))
        .any(|dir| {
            dir.ends_with("runtime/habits")
                || (dir.ends_with("habits")
                    && dir
                        .parent()
                        .and_then(Path::parent)
                        .is_some_and(|root| root.ends_with("roots")))
        })
}

fn native_habit(id: &str) -> Option<&str> {
    let key = id.strip_prefix("proxy-harness-child-")?;
    key.match_indices("-habit")
        .map(|(offset, _)| &key[offset + 1..])
        .find(|child| habit_firing(child))
}

impl Subagent {
    fn durable_child_id(
        self,
        id: &str,
        title: Option<&str>,
        source: Option<&str>,
        existing: Option<&str>,
    ) -> String {
        let valid = |child: &&str| {
            !child.trim().is_empty() && (self != Self::HabitFiring || habit_firing(child))
        };
        if let Some(child) = existing.filter(valid) {
            return child.to_owned();
        }
        if let Some(child) = source
            .and_then(|source| source.rsplit_once('/'))
            .map(|(_, child)| child)
            .filter(valid)
        {
            return child.to_owned();
        }
        match self {
            Self::HabitFiring => title
                .and_then(|title| title.strip_prefix("Subagent (")?.strip_suffix(')'))
                .filter(|child| habit_firing(child))
                .or_else(|| native_habit(id))
                .unwrap_or("habit:legacy:0")
                .to_owned(),
            Self::Spawned if id.starts_with("habit-") || id.starts_with("habit:") => {
                format!("child:{id}")
            }
            Self::Spawned => id.to_owned(),
        }
    }

    pub fn terminal(status: Option<&str>) -> bool {
        status.is_some_and(|status| {
            matches!(
                status,
                "done"
                    | "completed"
                    | "exited"
                    | "lost"
                    | "error"
                    | "failed"
                    | "cancelled"
                    | "budget"
                    | "stopped_early"
                    | "interrupted"
                    | "timed_out"
            ) || status.starts_with("error:")
        })
    }

    pub fn identify(
        id: &str,
        source: Option<&str>,
        child: Option<&str>,
        finished_child: bool,
    ) -> Option<Self> {
        if id.starts_with("proxy.direct.") || id.starts_with("proxy.habit.") {
            return None;
        }
        let native = id.strip_prefix("proxy-harness-child-");
        let source_child = source.and_then(|value| value.rsplit_once('/').map(|(_, id)| id));
        if native_habit(id).is_some()
            || source_child.is_some_and(habit_firing)
            || child.is_some_and(habit_firing)
        {
            return Some(Self::HabitFiring);
        }
        if native.is_none()
            && source_child
                .or(child)
                .is_some_and(|id| id.starts_with("habit-"))
        {
            return None;
        }
        (finished_child || native.is_some() || child.is_some_and(|id| !id.trim().is_empty()))
            .then_some(Self::Spawned)
    }

    pub fn from_row(
        conn: &rusqlite::Connection,
        id: &str,
        origin: (Option<&str>, Option<&str>),
        parent: Option<&str>,
        title: Option<&str>,
        source: Option<&str>,
        metadata: &serde_json::Value,
    ) -> rusqlite::Result<Option<(Self, String)>> {
        if !matches!(origin, (Some("direct"), Some("proxy" | "proxy-harness")))
            || id.starts_with("proxy.direct.")
            || id.starts_with("proxy.habit.")
            || metadata["proxy-harness"]["path"]
                .as_str()
                .is_some_and(|path| is_habit_lane_path(Path::new(path)))
        {
            return Ok(None);
        }
        let harness = &metadata["proxy-harness"];
        let child = harness["childId"].as_str().filter(|value| *value != id);
        let source_child = source.and_then(|value| value.rsplit_once('/').map(|(_, child)| child));
        let agent = harness["agentId"]
            .as_str()
            .filter(|agent| !agent.is_empty());
        for candidate in [child, source_child].into_iter().flatten() {
            let Some(slug) = candidate.strip_prefix("habit-") else {
                continue;
            };
            if harness["habitId"]
                .as_str()
                .is_some_and(|habit| habit == slug || habit == candidate)
            {
                return Ok(None);
            }
        }
        if let Some(slug) = child
            .or(source_child)
            .and_then(|child| child.strip_prefix("habit-"))
        {
            let owner = agent.or_else(|| source?.split_once('/').map(|(agent, _)| agent));
            let sql = "SELECT EXISTS(SELECT 1 FROM conversation_jobs WHERE id IN
                ('job:' || ?1 || ':' || ?3, 'job:proxy.direct.' || ?2 || ':' || ?3))";
            let standing = match conn.prepare_cached(sql) {
                Ok(mut query) => query
                    .query_row(rusqlite::params![parent, owner, slug], |row| {
                        row.get::<_, bool>(0)
                    })?,
                Err(_) if !conn.table_exists(None, "conversation_jobs")? => false,
                Err(error) => return Err(error),
            };
            if standing {
                return Ok(None);
            }
        }
        let mut classified = Self::identify(
            id,
            source,
            child,
            metadata["archive_scope"] == "finished_child",
        );
        if child.is_none() && uuid::Uuid::parse_str(id).is_ok() {
            if parent.is_some_and(|value| !value.trim().is_empty())
                && let Some(firing) = title
                    .and_then(|s| s.strip_prefix("Subagent (")?.strip_suffix(')'))
                    .filter(|key| habit_firing(key))
            {
                return Ok(Some((Self::HabitFiring, firing.to_owned())));
            }
            let mut query = conn.prepare_cached("SELECT legacy_id FROM external_row_id_aliases WHERE table_name='conversations' AND canonical_id=?1 AND legacy_id GLOB 'proxy-harness-child-*' ORDER BY legacy_id")?;
            let mut aliases = query.query([id])?;
            while let Some(alias) = aliases.next()? {
                let legacy = alias.get_ref(0)?.as_str()?;
                if let Some(key) = legacy
                    .strip_prefix("proxy-harness-child-")
                    .and_then(|key| key.strip_prefix(agent?))
                    .and_then(|key| key.strip_prefix('-'))
                    .filter(|key| !key.is_empty())
                {
                    return Ok(Some((
                        if habit_firing(key) {
                            Self::HabitFiring
                        } else {
                            Self::Spawned
                        },
                        key.to_owned(),
                    )));
                }
                if let Some(firing) = native_habit(legacy) {
                    return Ok(Some((Self::HabitFiring, firing.to_owned())));
                }
                if parent.is_some() {
                    classified.get_or_insert(Self::Spawned);
                }
            }
            if classified.is_none() && parent.is_some_and(|value| !value.trim().is_empty()) {
                let hosted_ref: Option<Option<String>> = if conn
                    .table_exists(None, "seat_runtimes")?
                {
                    conn.prepare_cached(
                        "SELECT session_ref FROM seat_runtimes
                         WHERE conversation_id=?1 AND driver_kind='proxy_harness' AND spawn_origin='spawn_agent'
                         LIMIT 1",
                    )?
                    .query_row([id], |row| row.get::<_, Option<String>>(0))
                    .optional()?
                } else {
                    None
                };
                if let Some(session_ref) = hosted_ref {
                    let key = session_ref
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with("habit-"))
                        .unwrap_or(id);
                    return Ok(Some((Self::Spawned, key.to_owned())));
                }
                if source.is_none()
                    && metadata.is_null()
                    && conn.table_exists(None, "items")?
                    && conn
                        .prepare_cached(
                            "SELECT EXISTS(SELECT 1 FROM items WHERE conversation_id=?1 AND source_provider='proxy_harness')",
                        )?
                        .query_row([id], |row| row.get::<_, bool>(0))?
                {
                    return Ok(Some((Self::Spawned, id.to_owned())));
                }
            }
        }
        Ok(classified.map(|kind| (kind, kind.durable_child_id(id, title, source, child))))
    }
}
