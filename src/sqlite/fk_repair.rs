//! Repair rows whose foreign key target no longer exists.
//!
//! Alpha data roots carry orphan rows from before foreign keys were enforced
//! everywhere. A migration that proves it left no violation behind trips on
//! that damage instead, and a broken link must never stop the app. The scrub
//! here runs once at the start of an alpha bridge and again, scoped, inside
//! the migrations that verify integrity: a nullable child column is cleared,
//! a NOT NULL child row is deleted, and the pass repeats until the check is
//! clean or a pass repairs nothing, so an orphan exposed by a deletion is
//! caught by the next pass. Only an error from SQLite itself is fatal.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rusqlite::{Connection, params};

use crate::sqlite::SqliteError;

/// What the scrub did to the rows of one (table, parent, column) group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OrphanRepairAction {
    /// The child column was set to NULL.
    Nulled,
    /// The child row was deleted.
    Deleted,
}

impl OrphanRepairAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Nulled => "nulled",
            Self::Deleted => "deleted",
        }
    }
}

/// One repaired group: every violating row of `table` whose `column`
/// referenced a missing `parent` row received `action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanRepair {
    pub table: String,
    pub parent: String,
    pub column: String,
    pub action: OrphanRepairAction,
    pub count: usize,
}

impl OrphanRepair {
    /// A migration step line describing this repair.
    pub fn describe(&self) -> String {
        match self.action {
            OrphanRepairAction::Nulled => format!(
                "Cleared {} on {} {} rows whose {} target is missing",
                self.column, self.count, self.table, self.parent
            ),
            OrphanRepairAction::Deleted => format!(
                "Deleted {} {} rows referencing missing {} through {}",
                self.count, self.table, self.parent, self.column
            ),
        }
    }
}

/// Total rows touched by a set of repairs.
pub fn repaired_row_total(repairs: &[OrphanRepair]) -> usize {
    repairs.iter().map(|repair| repair.count).sum()
}

/// One foreign key of a child table: the child columns it constrains, the
/// parent columns they must match, and whether every child column may hold
/// NULL.
#[derive(Debug, Clone)]
struct ForeignKeyShape {
    parent: String,
    columns: Vec<String>,
    parent_columns: Vec<Option<String>>,
    nullable: bool,
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn table_exists(conn: &Connection, table: &str, context: &str) -> Result<bool, SqliteError> {
    conn.query_row(
        "SELECT COUNT(*) FROM main.sqlite_master WHERE type = 'table' AND name = ?1",
        params![table],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count > 0)
    .map_err(|error| SqliteError::Other(format!("{context}: inspect table {table}: {error}")))
}

/// Columns of `table` in declaration order with their NOT NULL and primary
/// key flags.
fn table_columns(
    conn: &Connection,
    table: &str,
    context: &str,
) -> Result<Vec<(String, bool, bool)>, SqliteError> {
    let mut statement = conn
        .prepare(&format!("PRAGMA main.table_info({})", quote(table)))
        .map_err(|error| {
            SqliteError::Other(format!(
                "{context}: prepare table_info({table}) failed: {error}"
            ))
        })?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, bool>(3)?,
                row.get::<_, i64>(5)? > 0,
            ))
        })
        .map_err(|error| {
            SqliteError::Other(format!("{context}: table_info({table}) failed: {error}"))
        })?;
    rows.collect::<Result<_, _>>().map_err(|error| {
        SqliteError::Other(format!(
            "{context}: read table_info({table}) row failed: {error}"
        ))
    })
}

/// Map each foreign key index of `table` to its shape.
fn foreign_key_shapes(
    conn: &Connection,
    table: &str,
    context: &str,
) -> Result<HashMap<i64, ForeignKeyShape>, SqliteError> {
    let not_null: HashMap<String, bool> = table_columns(conn, table, context)?
        .into_iter()
        .map(|(name, not_null, _)| (name, not_null))
        .collect();

    let mut statement = conn
        .prepare(&format!("PRAGMA main.foreign_key_list({})", quote(table)))
        .map_err(|error| {
            SqliteError::Other(format!(
                "{context}: prepare foreign_key_list({table}) failed: {error}"
            ))
        })?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .map_err(|error| {
            SqliteError::Other(format!(
                "{context}: foreign_key_list({table}) failed: {error}"
            ))
        })?;

    // Composite keys arrive as one row per column; order them by sequence.
    let mut ordered: BTreeMap<(i64, i64), (String, String, Option<String>)> = BTreeMap::new();
    for row in rows {
        let (id, seq, parent, column, parent_column) = row.map_err(|error| {
            SqliteError::Other(format!(
                "{context}: read foreign_key_list({table}) row failed: {error}"
            ))
        })?;
        ordered.insert((id, seq), (parent, column, parent_column));
    }
    let mut shapes: HashMap<i64, ForeignKeyShape> = HashMap::new();
    for ((id, _), (parent, column, parent_column)) in ordered {
        let required = not_null.get(&column).copied().unwrap_or(false);
        let shape = shapes.entry(id).or_insert_with(|| ForeignKeyShape {
            parent,
            columns: Vec::new(),
            parent_columns: Vec::new(),
            nullable: true,
        });
        shape.columns.push(column);
        shape.parent_columns.push(parent_column);
        shape.nullable &= !required;
    }
    Ok(shapes)
}

/// The (table, fk index) pairs `PRAGMA foreign_key_check` reports for the
/// scope, with the parent each names.
fn violating_foreign_keys(
    conn: &Connection,
    tables: Option<&[&str]>,
    context: &str,
) -> Result<BTreeSet<(String, i64, String)>, SqliteError> {
    let pragmas: Vec<String> = match tables {
        None => vec!["PRAGMA main.foreign_key_check".to_string()],
        Some(tables) => {
            let mut pragmas = Vec::new();
            for table in tables {
                if table_exists(conn, table, context)? {
                    pragmas.push(format!("PRAGMA main.foreign_key_check({})", quote(table)));
                }
            }
            pragmas
        }
    };
    let mut violating = BTreeSet::new();
    for pragma in pragmas {
        let mut statement = conn.prepare(&pragma).map_err(|error| {
            SqliteError::Other(format!("{context}: prepare {pragma} failed: {error}"))
        })?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|error| SqliteError::Other(format!("{context}: {pragma} failed: {error}")))?;
        for row in rows {
            violating.insert(row.map_err(|error| {
                SqliteError::Other(format!("{context}: read {pragma} row failed: {error}"))
            })?);
        }
    }
    Ok(violating)
}

/// SQL selecting the rows of `table` whose `shape` key names a missing
/// parent row. Mirrors SQLite's MATCH SIMPLE rule: a key with any NULL
/// column is never a violation. A parent table that no longer exists makes
/// every complete key an orphan.
fn orphan_predicate(
    conn: &Connection,
    table: &str,
    shape: &ForeignKeyShape,
    context: &str,
) -> Result<String, SqliteError> {
    let child = quote(table);
    let complete = shape
        .columns
        .iter()
        .map(|column| format!("{child}.{} IS NOT NULL", quote(column)))
        .collect::<Vec<_>>()
        .join(" AND ");
    if !table_exists(conn, &shape.parent, context)? {
        return Ok(complete);
    }
    let parent_primary_key: Vec<String> = table_columns(conn, &shape.parent, context)?
        .into_iter()
        .filter(|(_, _, primary)| *primary)
        .map(|(name, _, _)| name)
        .collect();
    let mut matches = Vec::new();
    for (index, column) in shape.columns.iter().enumerate() {
        let parent_column = match shape.parent_columns.get(index).cloned().flatten() {
            Some(column) => column,
            None => parent_primary_key.get(index).cloned().ok_or_else(|| {
                SqliteError::Other(format!(
                    "{context}: {table} foreign key to {} has no parent column",
                    shape.parent
                ))
            })?,
        };
        matches.push(format!(
            "parent.{} = {child}.{}",
            quote(&parent_column),
            quote(column)
        ));
    }
    Ok(format!(
        "{complete} AND NOT EXISTS (SELECT 1 FROM main.{} parent WHERE {})",
        quote(&shape.parent),
        matches.join(" AND ")
    ))
}

/// Run one repair pass over the scope. Returns the repairs made.
fn repair_pass(
    conn: &Connection,
    tables: Option<&[&str]>,
    context: &str,
) -> Result<Vec<OrphanRepair>, SqliteError> {
    let violating = violating_foreign_keys(conn, tables, context)?;
    if violating.is_empty() {
        return Ok(Vec::new());
    }

    let mut shapes_by_table: HashMap<String, HashMap<i64, ForeignKeyShape>> = HashMap::new();
    let mut repairs = Vec::new();
    for (table, fk_index, parent) in violating {
        if !shapes_by_table.contains_key(&table) {
            let shapes = foreign_key_shapes(conn, &table, context)?;
            shapes_by_table.insert(table.clone(), shapes);
        }
        let shape = shapes_by_table
            .get(&table)
            .and_then(|shapes| shapes.get(&fk_index))
            .ok_or_else(|| {
                SqliteError::Other(format!(
                    "{context}: foreign_key_check({table}) reported unknown fk index {fk_index}"
                ))
            })?
            .clone();
        let predicate = orphan_predicate(conn, &table, &shape, context)?;
        let column = shape.columns.join(", ");

        let (action, sql) = if shape.nullable {
            let assignments = shape
                .columns
                .iter()
                .map(|column| format!("{} = NULL", quote(column)))
                .collect::<Vec<_>>()
                .join(", ");
            (
                OrphanRepairAction::Nulled,
                format!(
                    "UPDATE main.{} SET {assignments} WHERE {predicate}",
                    quote(&table)
                ),
            )
        } else {
            (
                OrphanRepairAction::Deleted,
                format!("DELETE FROM main.{} WHERE {predicate}", quote(&table)),
            )
        };
        let count = conn.execute(&sql, []).map_err(|error| {
            SqliteError::Other(format!(
                "{context}: repair {table}.{column} rows referencing missing {parent}: {error}"
            ))
        })?;
        if count > 0 {
            repairs.push(OrphanRepair {
                table,
                parent,
                column,
                action,
                count,
            });
        }
    }
    Ok(repairs)
}

/// Repair every row of `tables` (all tables in `main` when `None`) whose
/// foreign key target is missing. A nullable child column is set to NULL; a
/// NOT NULL child row is deleted. Passes repeat until `foreign_key_check` is
/// clean for the scope or a pass repairs nothing. Each repaired group is
/// logged once. `context` prefixes errors and log lines, e.g. `"v73"`.
///
/// Run this with `PRAGMA foreign_keys = OFF` (or inside a transaction that
/// already has it off): with enforcement on, deleting a child row that is
/// itself a parent can cascade or be refused, and the loop here is what
/// handles the orphans a deletion exposes.
pub fn repair_orphan_foreign_keys(
    conn: &Connection,
    tables: Option<&[&str]>,
    context: &str,
) -> Result<Vec<OrphanRepair>, SqliteError> {
    let mut repairs: Vec<OrphanRepair> = Vec::new();
    loop {
        let pass = repair_pass(conn, tables, context)?;
        if pass.is_empty() {
            break;
        }
        for repair in pass {
            tracing::info!(
                table = %repair.table,
                parent = %repair.parent,
                column = %repair.column,
                action = repair.action.as_str(),
                count = repair.count,
                "{context}: repaired orphan foreign key rows"
            );
            match repairs.iter_mut().find(|existing| {
                existing.table == repair.table
                    && existing.parent == repair.parent
                    && existing.column == repair.column
                    && existing.action == repair.action
            }) {
                Some(existing) => existing.count += repair.count,
                None => repairs.push(repair),
            }
        }
    }
    Ok(repairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE parents (id TEXT PRIMARY KEY);
             CREATE TABLE children (
                id TEXT PRIMARY KEY,
                parent_id TEXT NOT NULL REFERENCES parents(id),
                note_id TEXT REFERENCES parents(id)
             );
             CREATE TABLE grandchildren (
                id TEXT PRIMARY KEY,
                child_id TEXT NOT NULL REFERENCES children(id)
             );
             CREATE TABLE keyed (
                child_id TEXT NOT NULL REFERENCES children(id),
                slot INTEGER NOT NULL,
                PRIMARY KEY (child_id, slot)
             ) WITHOUT ROWID;
             INSERT INTO parents VALUES ('p1');
             INSERT INTO children VALUES ('c-ok', 'p1', NULL);
             INSERT INTO children VALUES ('c-note', 'p1', 'p-gone');
             INSERT INTO children VALUES ('c-orphan', 'p-gone', NULL);
             INSERT INTO grandchildren VALUES ('g-ok', 'c-ok');
             INSERT INTO grandchildren VALUES ('g-exposed', 'c-orphan');
             INSERT INTO keyed VALUES ('c-ok', 1);
             INSERT INTO keyed VALUES ('c-gone', 1);",
        )
        .unwrap();
        conn
    }

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    #[test]
    fn nulls_nullable_columns_deletes_required_rows_and_follows_the_chain() {
        let conn = fixture();
        let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();

        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
            0
        );
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM children WHERE id = 'c-orphan'"),
            0
        );
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM grandchildren WHERE id = 'g-exposed'"
            ),
            0
        );
        let note: Option<String> = conn
            .query_row(
                "SELECT note_id FROM children WHERE id = 'c-note'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(note, None);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM children"), 2);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM grandchildren"), 1);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM keyed"), 1);

        assert_eq!(repaired_row_total(&repairs), 4);
        for expected in [
            OrphanRepair {
                table: "children".into(),
                parent: "parents".into(),
                column: "note_id".into(),
                action: OrphanRepairAction::Nulled,
                count: 1,
            },
            OrphanRepair {
                table: "children".into(),
                parent: "parents".into(),
                column: "parent_id".into(),
                action: OrphanRepairAction::Deleted,
                count: 1,
            },
            OrphanRepair {
                table: "grandchildren".into(),
                parent: "children".into(),
                column: "child_id".into(),
                action: OrphanRepairAction::Deleted,
                count: 1,
            },
            OrphanRepair {
                table: "keyed".into(),
                parent: "children".into(),
                column: "child_id".into(),
                action: OrphanRepairAction::Deleted,
                count: 1,
            },
        ] {
            assert!(repairs.contains(&expected), "{expected:?} in {repairs:?}");
        }
    }

    #[test]
    fn scoped_repair_leaves_other_tables_alone() {
        let conn = fixture();
        let repairs = repair_orphan_foreign_keys(&conn, Some(&["children"]), "test").unwrap();

        assert_eq!(repaired_row_total(&repairs), 2);
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM grandchildren WHERE id = 'g-exposed'"
            ),
            1
        );
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM pragma_foreign_key_check('grandchildren')"
            ),
            1
        );
    }

    #[test]
    fn a_missing_parent_table_orphans_every_complete_key() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE children (
                id TEXT PRIMARY KEY,
                parent_id TEXT REFERENCES parents(id)
             );
             INSERT INTO children VALUES ('c1', 'p1');
             INSERT INTO children VALUES ('c2', NULL);",
        )
        .unwrap();
        let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();
        assert_eq!(repaired_row_total(&repairs), 1);
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM children WHERE parent_id IS NULL"
            ),
            2
        );
    }

    #[test]
    fn composite_keys_with_a_null_column_are_not_violations() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE parents (a TEXT, b TEXT, PRIMARY KEY (a, b));
             CREATE TABLE children (
                id TEXT PRIMARY KEY,
                a TEXT,
                b TEXT,
                FOREIGN KEY (a, b) REFERENCES parents(a, b)
             );
             INSERT INTO parents VALUES ('x', 'y');
             INSERT INTO children VALUES ('ok', 'x', 'y');
             INSERT INTO children VALUES ('partial', 'x', NULL);
             INSERT INTO children VALUES ('broken', 'x', 'z');",
        )
        .unwrap();
        let repairs = repair_orphan_foreign_keys(&conn, None, "test").unwrap();
        assert_eq!(repairs.len(), 1);
        assert_eq!(repairs[0].column, "a, b");
        assert_eq!(repairs[0].count, 1);
        let partial: Option<String> = conn
            .query_row("SELECT a FROM children WHERE id = 'partial'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(partial.as_deref(), Some("x"));
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM pragma_foreign_key_check"),
            0
        );
    }
}
