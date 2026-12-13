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
    child.starts_with("habit:")
        || (child.starts_with("habit-")
            && child.rsplit_once('-').is_some_and(|(_, suffix)| {
                suffix.len() == 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
            }))
}

impl Subagent {
    pub fn durable_child_id(
        self,
        id: &str,
        title: Option<&str>,
        source: Option<&str>,
        existing: Option<&str>,
    ) -> String {
        if let Some(child) = existing.filter(|child| !child.trim().is_empty()) {
            return child.to_owned();
        }
        if let Some(child) = source
            .and_then(|source| source.rsplit_once('/'))
            .map(|(_, child)| child)
            .filter(|child| !child.trim().is_empty())
        {
            return child.to_owned();
        }
        match self {
            Self::HabitFiring => title
                .and_then(|title| title.strip_prefix("Subagent (")?.strip_suffix(')'))
                .filter(|child| child.starts_with("habit:") && child.len() > 5)
                .unwrap_or("habit:legacy")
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
        title: Option<&str>,
        source: Option<&str>,
        child: Option<&str>,
        finished_child: bool,
    ) -> Option<Self> {
        if id.starts_with("proxy.direct.") || id.starts_with("proxy.habit.") {
            return None;
        }
        let native = id.strip_prefix("proxy-harness-child-");
        let source_child = source.and_then(|value| value.rsplit_once('/').map(|(_, id)| id));
        if native.is_some_and(|key| key.contains("-habit:") || key.contains("-habit-"))
            || title.is_some_and(|value| value.starts_with("Subagent (habit:"))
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
        id: &str,
        kind: Option<&str>,
        provider: Option<&str>,
        title: Option<&str>,
        source: Option<&str>,
        metadata: &serde_json::Value,
    ) -> Option<Self> {
        if kind != Some("direct") || !matches!(provider, Some("proxy" | "proxy-harness")) {
            return None;
        }
        Self::identify(
            id,
            title,
            source,
            metadata["proxy-harness"]["childId"].as_str(),
            metadata["archive_scope"] == "finished_child",
        )
    }
}
