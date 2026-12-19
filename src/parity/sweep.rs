//! One schema swept against PostgreSQL: rows generated from its columns,
//! requests drawn from those rows, and every answer rlsish gives compared
//! with `SELECT` under row security.

use alloc::{
    borrow::ToOwned,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use diesel::{
    connection::SimpleConnection, pg::PgConnection, prelude::*, result::Error as DieselError,
    sql_types::Text,
};
use serde_json::{Map, Value};
use sql_traits::{parity::identifier, prelude::*};
use sqlparser::{ast::DataType, dialect::PostgreSqlDialect};

use super::{JsonbRow, ParityError, Pass, guarded, image, postgres_answer, qualified, sql};
use crate::{Answer, Image, Judge, Request, Residual, ResidualGate, Statement};

/// The role the sweep acts as beside the schema's own, granted `SELECT` on
/// every table.
pub const SWEEP_ROLE: &str = "rlsish_sweep";

/// How many rows the seeding inserts into every table.
const ROWS: usize = 4;

/// How many rows the seeding tries per table and round.
const ATTEMPTS: usize = 3 * ROWS;

/// The most seeding rounds, each finding the rows the earlier ones gave
/// the foreign keys, the seeding stopping at the first that inserts none.
const ROUNDS: usize = 8;

/// The most string literals of the schema the seeding writes.
const LITERALS: usize = 12;

/// The most string literals of the schema a request sets a setting to.
const REQUESTED_LITERALS: usize = 4;

/// The most values of the seeded rows a request sets a setting to.
const SEEDED: usize = 3;

/// Text the sweep's rows and requests hold.
const TEXTS: [&str; 3] = ["alice", "bob", "carol"];

/// UUIDs the sweep's rows and requests hold.
const UUIDS: [&str; 3] = [
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002",
    "00000000-0000-4000-8000-000000000003",
];

/// Numbers the sweep's rows and requests hold.
const NUMBERS: [&str; 3] = ["1", "2", "3"];

/// A request value that is no valid identity of any type.
const MALFORMED: &str = "rlsish-malformed";

/// One text column of a query.
#[derive(QueryableByName)]
struct Named {
    #[diesel(sql_type = Text)]
    text: String,
}

/// What a sweep found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    /// How many rows the sweep inserted beside the schema's seed.
    pub inserted: usize,
    /// How many requests it asked as.
    pub requests: usize,
    /// How many answers it compared with PostgreSQL.
    pub compared: usize,
    /// How many of them rlsish settled without PostgreSQL.
    pub settled: usize,
    /// Compiled gate evaluations checked against the engine.
    pub compiled: usize,
    /// Gate evaluations using the engine fallback.
    pub fallback: usize,
    /// How many answers rlsish left to PostgreSQL, per table.
    pub undecided: BTreeMap<String, usize>,
    /// How many of those answers each part left unsettled, per table, a
    /// part spelled as [`crate::Judge`] names why it leaves an answer open.
    pub unsettled: BTreeMap<String, BTreeMap<String, usize>>,
    /// Each table rlsish could not judge, with its reason.
    pub unjudged: BTreeMap<String, String>,
    /// Each table that holds no row to read, its policies left untested,
    /// with PostgreSQL's refusal of the sweep's last insert into it.
    pub empty: BTreeMap<String, String>,
    /// Every answer PostgreSQL contradicts.
    pub wrong: Vec<WrongAnswer>,
}

/// Which of rlsish's answers PostgreSQL contradicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answerer {
    /// The answer rlsish settled from the row and the request.
    Settled,
    /// The answer of the residual statements rlsish rendered.
    Residual,
}

/// An answer of rlsish PostgreSQL contradicts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrongAnswer {
    /// The table read, as a statement names it.
    pub table: String,
    /// Who read it.
    pub request: Request,
    /// The row as `to_jsonb` spells it.
    pub row: String,
    /// What `SELECT` under row security answered.
    pub postgres: Answer,
    /// What rlsish answered.
    pub rlsish: Answer,
    /// Which answer of rlsish it was.
    pub answerer: Answerer,
}

/// `schema` with [`SWEEP_ROLE`] created and granted `SELECT` on every table
/// and `USAGE` on every schema holding one, as [`sweep`] expects it loaded.
///
/// # Errors
///
/// Returns [`ParityError::Unread`] when rlsish cannot read `schema`.
pub fn swept_schema(schema: &str) -> Result<String, ParityError> {
    use core::fmt::Write as _;
    let database = parsed(schema)?;
    let role = identifier(SWEEP_ROLE);
    let mut swept = schema.trim_end().to_owned();
    if !swept.ends_with(';') {
        swept.push(';');
    }
    let mut schemas = BTreeSet::new();
    // Writing into a `String` cannot fail.
    let _ = writeln!(swept, "\nCREATE ROLE {role} NOLOGIN;");
    for table in database.tables() {
        if let Some(name) = table.stored_table_schema() {
            schemas.insert(name.into_owned());
        }
        let _ = writeln!(swept, "GRANT SELECT ON {} TO {role};", qualified(table));
    }
    for name in schemas {
        let _ = writeln!(
            swept,
            "GRANT USAGE ON SCHEMA {} TO {role};",
            identifier(&name)
        );
    }
    Ok(swept)
}

/// `schema` as rlsish reads it.
fn parsed(schema: &str) -> Result<ParserDB, ParityError> {
    ParserDB::parse(&PostgreSqlDialect {}, schema)
        .map_err(|error| ParityError::Unread(error.to_string()))
}

/// Sweeps `schema`, which [`swept_schema`] returned and `connection`
/// reaches loaded as a superuser, `session` opening a fresh connection to
/// the same database as the same user.
///
/// Rows are inserted into every table from its columns' types, its foreign
/// keys and the schema's string literals. Every declared role reads every
/// row of every table under every request the sweep draws, each request in
/// a session of its own, since a setting once set in a session stays
/// defined there as empty text after its transaction rolls back. Each
/// answer rlsish settles is compared with PostgreSQL, and so is the
/// residual's answer wherever rlsish settles none.
///
/// # Errors
///
/// Returns a [`ParityError`] when rlsish cannot read the schema or
/// PostgreSQL fails outside a statement under test.
pub fn sweep(
    schema: &str,
    connection: &mut PgConnection,
    mut session: impl FnMut() -> Result<PgConnection, ParityError>,
) -> Result<Sweep, ParityError> {
    let database = parsed(schema)?;
    let tables: Vec<_> = database.tables().collect();
    let roles: Vec<String> = database
        .roles()
        .map(|role| role.stored_name().into_owned())
        .collect();
    let mut columns = BTreeMap::new();
    let mut settings = BTreeSet::new();
    for table in &tables {
        let named: Vec<String> = table
            .columns(&database)
            .map_err(crate::Error::from)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let read: Vec<&str> = named.iter().map(String::as_str).collect();
        for role in &roles {
            if let Ok(reads) =
                crate::reads(&database, table, Statement::Select { columns: &read }, role)
            {
                settings.extend(reads.settings().named().map(str::to_owned));
            }
        }
        columns.insert(qualified(table), named);
    }
    let literals: Vec<String> = literals(schema)
        .into_iter()
        .filter(|literal| !settings.contains(&literal.to_ascii_lowercase()))
        .take(LITERALS)
        .collect();
    let mut found = Sweep::default();
    // Every row's deferred constraints are checked right after its insert
    // and its own triggers, behind the savepoint that drops a refused row,
    // so none is left to fail the commit.
    connection.batch_execute("BEGIN; SET CONSTRAINTS ALL DEFERRED")?;
    let mut seeding: BTreeMap<String, Seeding> = BTreeMap::new();
    for replica in [false, true] {
        if replica {
            // Foreign keys and triggers run as triggers, which the replica
            // role skips, so a table no row reached through them still gets
            // rows its own constraints accept.
            connection.batch_execute("SET LOCAL session_replication_role = replica")?;
        }
        for _ in 0..ROUNDS {
            let before = found.inserted;
            for table in &tables {
                let relation = qualified(table);
                let state = seeding.entry(relation.clone()).or_default();
                if state.inserted < ROWS && !(replica && state.inserted > 0) {
                    state.seed(connection, &relation, &literals)?;
                }
            }
            found.inserted = seeding.values().map(|state| state.inserted).sum();
            if found.inserted == before {
                break;
            }
        }
    }
    connection.batch_execute("SET LOCAL session_replication_role = origin; COMMIT")?;
    let mut rows = BTreeMap::new();
    let mut seeded = Vec::new();
    for table in &tables {
        let relation = qualified(table);
        let held = held(connection, &database, table, &relation, &columns[&relation])?;
        for row in &held {
            seeded.extend(scalars(&row.row));
        }
        if held.is_empty() {
            let reason = seeding
                .get_mut(&relation)
                .and_then(|state| state.refusal.take())
                .unwrap_or_else(|| "no insert was refused".to_owned());
            found.empty.insert(relation.clone(), reason);
        }
        rows.insert(relation, held);
    }
    let values = values(&literals, seeded);
    let login = diesel::sql_query("SELECT CAST(session_user AS TEXT) AS text")
        .get_result::<Named>(connection)?
        .text;
    let deployment = Deployment::new(
        login,
        roles.iter().cloned(),
        settings.iter().filter_map(|name| {
            SessionSetting::value(name.clone(), SettingValue::Scalar(DataType::Text))
                .ok()
                .map(SessionSetting::may_be_unset)
        }),
    )?;
    let mut swept = Swept {
        database: &database,
        deployment: &deployment,
        tables: &tables,
        columns: &columns,
        rows: &rows,
        found,
    };
    for role in &roles {
        let determined = swept.determined(role);
        for request in requests(role, &settings, &values) {
            swept.ask(&mut session()?, &determined, &request)?;
        }
    }
    Ok(swept.found)
}

/// The rows of `relation` as the sweep hands them to rlsish and PostgreSQL.
fn held(
    connection: &mut PgConnection,
    database: &ParserDB,
    table: &<ParserDB as DatabaseLike>::Table,
    relation: &str,
    columns: &[String],
) -> Result<Vec<Held>, ParityError> {
    let mut held = Vec::new();
    for (ctid, row) in stored(connection, relation, columns)? {
        let image = image(connection, relation, columns, &row)?;
        let literal = ResidualGate::row(database, table, &image, false)?;
        held.push(Held {
            ctid,
            row,
            image,
            literal,
        });
    }
    Ok(held)
}

/// The strings and numbers `row` holds, as text.
fn scalars(row: &Value) -> impl Iterator<Item = String> + '_ {
    row.as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter_map(|value| match value {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        })
}

/// The values the sweep's requests set their settings to: two of the texts
/// and of the UUIDs the rows hold, one number, the first of the schema's
/// `literals` and of the values of the `seeded` rows, the empty string and
/// a malformed identity.
fn values(literals: &[String], seeded: Vec<String>) -> Vec<String> {
    let mut values: Vec<String> = TEXTS[..2]
        .iter()
        .chain(&UUIDS[..2])
        .chain(&NUMBERS[..1])
        .map(|value| (*value).to_owned())
        .chain(literals.iter().take(REQUESTED_LITERALS).cloned())
        .collect();
    let drawn = values.len() + SEEDED;
    for text in seeded {
        if values.len() >= drawn {
            break;
        }
        if !values.contains(&text) {
            values.push(text);
        }
    }
    values.extend([String::new(), MALFORMED.to_owned()]);
    values
}

/// A sweep in progress, its rows held and its requests being asked.
struct Swept<'s> {
    database: &'s ParserDB,
    deployment: &'s Deployment,
    tables: &'s [&'s <ParserDB as DatabaseLike>::Table],
    columns: &'s BTreeMap<String, Vec<String>>,
    rows: &'s BTreeMap<String, Vec<Held>>,
    found: Sweep,
}

/// What rlsish determines once for one role reading one table.
struct Determined<'s> {
    judge: Judge<'s, ParserDB>,
    /// The residual, absent where rlsish refuses it.
    residual: Option<Residual>,
}

impl<'s> Swept<'s> {
    /// The judge and residual of a `SELECT` of every column of each table
    /// `role` reads, the tables and residuals rlsish cannot determine noted
    /// instead.
    fn determined(&mut self, role: &str) -> BTreeMap<String, Determined<'s>> {
        let mut determined = BTreeMap::new();
        for table in self.tables {
            let relation = qualified(table);
            let read: Vec<&str> = self.columns[&relation].iter().map(String::as_str).collect();
            let statement = Statement::Select { columns: &read };
            let judge = match Judge::new(self.database, self.deployment, table, statement, role) {
                Ok(judge) => judge,
                Err(error) => {
                    self.found.unjudged.insert(relation, error.to_string());
                    continue;
                }
            };
            // A table whose residual rlsish refuses still has its settled
            // answers compared.
            let residual = match crate::residual(self.database, table, statement, role) {
                Ok(residual) => Some(residual),
                Err(error) => {
                    self.found
                        .unjudged
                        .insert(relation.clone(), error.to_string());
                    None
                }
            };
            determined.insert(relation, Determined { judge, residual });
        }
        determined
    }

    /// Compares every answer rlsish gives `request` with PostgreSQL's, in one
    /// transaction rolled back after.
    fn ask(
        &mut self,
        connection: &mut PgConnection,
        determined: &BTreeMap<String, Determined<'s>>,
        request: &Request,
    ) -> Result<(), ParityError> {
        self.found.requests += 1;
        connection.batch_execute("BEGIN")?;
        connection.batch_execute(&format!("SET LOCAL ROLE {}", identifier(&request.role)))?;
        for (name, value) in &request.settings {
            diesel::select(sql::set_config(name, value, true)).get_result::<String>(connection)?;
        }
        for (relation, determined) in determined {
            let judge = match determined.judge.request(request) {
                Ok(judge) => judge,
                Err(error) => {
                    self.found
                        .unjudged
                        .insert(relation.clone(), error.to_string());
                    continue;
                }
            };
            let read = &self.columns[relation];
            let seen = guarded(connection, |session| visible(session, relation, read))?;
            for held in &self.rows[relation] {
                let (compiled, fallback) = judge.check_compiled(Some(&held.image), None)?;
                self.found.compiled += compiled;
                self.found.fallback += fallback;
                let postgres = match &seen {
                    Ok(seen) if seen.contains(&held.row) => Answer::Allowed,
                    Ok(_) => Answer::Filtered,
                    Err(_) => alone(connection, relation, &held.ctid)?,
                };
                let local = match judge.answer(Some(&determined.judge.image(&held.image)), None) {
                    Ok(local) => local,
                    Err(error) => {
                        self.found
                            .unjudged
                            .insert(relation.clone(), error.to_string());
                        continue;
                    }
                };
                self.found.compared += 1;
                // The residual answers what rlsish leaves undecided, so only
                // those answers run it. A `SELECT`'s gates read the existing
                // row alone, which the sweep always supplies.
                let residual = match determined
                    .residual
                    .as_ref()
                    .filter(|_| local == Answer::Undecided)
                {
                    Some(residual) => {
                        postgres_answer(connection, residual, [Some(held.literal.as_str()), None])?
                            .map(|answered| answered.answer)
                    }
                    None => None,
                };
                let found = &mut self.found;
                let mut wrong = |rlsish: Answer, answerer| {
                    if !rlsish.admits(&postgres) {
                        found.wrong.push(WrongAnswer {
                            table: relation.clone(),
                            request: request.clone(),
                            row: held.row.to_string(),
                            postgres: postgres.clone(),
                            rlsish,
                            answerer,
                        });
                    }
                };
                if let Some(residual) = residual {
                    wrong(residual, Answerer::Residual);
                }
                if local == Answer::Undecided {
                    *found.undecided.entry(relation.clone()).or_default() += 1;
                    let parts = judge.unsettled(Some(&held.image), None)?;
                    let census = found.unsettled.entry(relation.clone()).or_default();
                    for part in parts {
                        *census.entry(part).or_default() += 1;
                    }
                } else {
                    wrong(local, Answerer::Settled);
                    found.settled += 1;
                }
            }
        }
        connection.batch_execute("ROLLBACK")?;
        Ok(())
    }
}

/// One row the sweep reads, with what rlsish and PostgreSQL are handed.
struct Held {
    /// Where PostgreSQL stores it, as `ctid` spells it.
    ctid: String,
    /// The row as `to_jsonb` spells it.
    row: Value,
    /// The row as rlsish judges it.
    image: Image,
    /// The row as a residual's statements bind it.
    literal: String,
}

/// The requests `role` is swept under: every setting unset, each of `names`
/// set alone to each of `values`, and all of them set to each value.
fn requests(role: &str, names: &BTreeSet<String>, values: &[String]) -> Vec<Request> {
    let request = |settings: BTreeMap<String, String>| Request {
        role: role.to_owned(),
        settings,
    };
    let mut requests = vec![request(BTreeMap::new())];
    for name in names {
        for value in values {
            requests.push(request(BTreeMap::from([(name.clone(), value.clone())])));
        }
    }
    if names.len() > 1 {
        for value in values {
            requests.push(request(
                names
                    .iter()
                    .map(|name| (name.clone(), value.clone()))
                    .collect(),
            ));
        }
    }
    requests
}

/// Every row of `relation` the session sees, as `to_jsonb` spells its
/// `columns`.
fn visible(
    session: &mut PgConnection,
    relation: &str,
    columns: &[String],
) -> Result<Vec<Value>, DieselError> {
    // The schema names the table and its columns at runtime.
    Ok(diesel::sql_query(format!(
        "SELECT to_jsonb(s) AS row FROM (SELECT {} FROM {relation}) s",
        projection(columns)
    ))
    .load::<JsonbRow>(session)?
    .into_iter()
    .map(|row| row.row)
    .collect())
}

/// Every row of `relation` as the owner reads it, beside its `ctid`.
fn stored(
    connection: &mut PgConnection,
    relation: &str,
    columns: &[String],
) -> Result<Vec<(String, Value)>, DieselError> {
    let picked = columns
        .iter()
        .map(|column| format!("t.{}", identifier(column)))
        .collect::<Vec<_>>()
        .join(", ");
    // The schema names the table and its columns at runtime.
    Ok(diesel::sql_query(format!(
        "SELECT jsonb_build_array(CAST(t.ctid AS TEXT), to_jsonb(s)) AS row \
         FROM {relation} t CROSS JOIN LATERAL (SELECT {picked}) s"
    ))
    .load::<JsonbRow>(connection)?
    .into_iter()
    .filter_map(|pair| match pair.row {
        Value::Array(mut pair) if pair.len() == 2 => {
            let row = pair.pop()?;
            let ctid = pair.pop()?.as_str()?.to_owned();
            Some((ctid, row))
        }
        _ => None,
    })
    .collect())
}

/// `columns` quoted and joined for a `SELECT` list.
fn projection(columns: &[String]) -> String {
    columns
        .iter()
        .map(|column| identifier(column))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the session's `SELECT` of `relation` answers for the row stored at
/// `ctid` alone, read by a TID scan that hands the policies no other row.
fn alone(session: &mut PgConnection, relation: &str, ctid: &str) -> Result<Answer, DieselError> {
    // The schema names the table at runtime.
    let query =
        format!("SELECT EXISTS (SELECT FROM {relation} WHERE ctid = CAST($1 AS tid)) AS passes");
    let answer = guarded(session, |session| {
        diesel::sql_query(&query)
            .bind::<Text, _>(ctid)
            .get_result::<Pass>(session)
    })?;
    Ok(match answer {
        Ok(Pass { passes: true }) => Answer::Allowed,
        Ok(Pass { passes: false }) => Answer::Filtered,
        Err(raise) => Answer::Raised(raise.sqlstate),
    })
}

/// One column as the seeding reads it from the catalog.
struct Column {
    name: String,
    spelled: String,
    category: String,
    nullable: bool,
    generated: bool,
    labels: Vec<String>,
    element: Option<String>,
}

/// One foreign key of a table, its columns and the referenced table and
/// columns.
struct ForeignKey {
    columns: Vec<String>,
    referenced: String,
    targets: Vec<String>,
}

/// How far the seeding of one table got.
#[derive(Default)]
struct Seeding {
    /// How many rows went in.
    inserted: usize,
    /// How many rows were tried, which picks the next one's values.
    tried: usize,
    /// PostgreSQL's message for the last row refused.
    refusal: Option<String>,
}

impl Seeding {
    /// Tries up to [`ATTEMPTS`] rows on `relation` until it holds [`ROWS`],
    /// each behind a savepoint so a row its constraints or triggers refuse
    /// is left out.
    fn seed(
        &mut self,
        connection: &mut PgConnection,
        relation: &str,
        literals: &[String],
    ) -> Result<(), DieselError> {
        let columns = catalog_columns(connection, relation)?;
        let keys = foreign_keys(connection, relation)?;
        let mut referenced_tuples = Vec::with_capacity(keys.len());
        for key in &keys {
            referenced_tuples.push(referenced(connection, key)?);
        }
        for _ in 0..ATTEMPTS {
            if self.inserted >= ROWS {
                break;
            }
            let offset = self.tried;
            self.tried += 1;
            let mut values: BTreeMap<&str, Option<String>> = BTreeMap::new();
            // Every other row writes fresh values into its foreign key
            // columns, for a trigger that creates the referenced row itself.
            let referencing = keys
                .iter()
                .zip(&referenced_tuples)
                .filter(|_| offset.is_multiple_of(2));
            for (key, tuples) in referencing {
                let tuple = (!tuples.is_empty()).then(|| &tuples[(offset / 2) % tuples.len()]);
                for (position, column) in key.columns.iter().enumerate() {
                    values.insert(
                        column,
                        tuple.and_then(|tuple| tuple.get(position).cloned().flatten()),
                    );
                }
            }
            let mut names = Vec::new();
            let mut written = Vec::new();
            for (position, column) in columns.iter().enumerate() {
                if column.generated {
                    continue;
                }
                let value = match values.get(column.name.as_str()) {
                    Some(value) => value.clone(),
                    None if column.nullable && (offset + position) % ROWS == ROWS - 1 => None,
                    None => Some(pick(column, literals, offset + position)),
                };
                names.push(identifier(&column.name));
                written.push(value.map_or_else(
                    || "NULL".to_owned(),
                    |value| {
                        format!(
                            "CAST('{}' AS {})",
                            value.replace('\'', "''"),
                            column.spelled
                        )
                    },
                ));
            }
            // The schema names the table and its columns at runtime.
            let insert = format!(
                "INSERT INTO {relation} ({}) VALUES ({}); \
                 SET CONSTRAINTS ALL IMMEDIATE; SET CONSTRAINTS ALL DEFERRED",
                names.join(", "),
                written.join(", ")
            );
            connection.batch_execute("SAVEPOINT rlsish_seed")?;
            match connection.batch_execute(&insert) {
                Ok(()) => {
                    connection.batch_execute("RELEASE SAVEPOINT rlsish_seed")?;
                    self.inserted += 1;
                }
                Err(DieselError::DatabaseError(_, information)) => {
                    connection.batch_execute(
                        "ROLLBACK TO SAVEPOINT rlsish_seed; SET CONSTRAINTS ALL DEFERRED",
                    )?;
                    self.refusal = Some(information.message().to_owned());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// The value the seeding writes into `column` at `index`: the column's
/// pool in order, then fresh numbers, UUIDs and text past its end.
fn pick(column: &Column, literals: &[String], index: usize) -> String {
    let pool = pool(column, literals);
    if let Some(value) = pool.get(index) {
        return value.clone();
    }
    match column.category.as_str() {
        "N" => (index + 1).to_string(),
        "U" if column.spelled.eq_ignore_ascii_case("uuid") => {
            format!("00000000-0000-4000-8000-{:012}", index + 1)
        }
        "S" => format!("{}{index}", TEXTS[index % TEXTS.len()]),
        _ => pool[index % pool.len()].clone(),
    }
}

/// The values the seeding writes into `column`.
fn pool(column: &Column, literals: &[String]) -> Vec<String> {
    let owned = |values: &[&str]| values.iter().map(|value| (*value).to_owned()).collect();
    let texts = || -> Vec<String> {
        TEXTS
            .iter()
            .map(|text| (*text).to_owned())
            .chain(literals.iter().cloned())
            .collect()
    };
    let spelled = column.spelled.to_ascii_lowercase();
    match column.category.as_str() {
        "E" if !column.labels.is_empty() => column.labels.clone(),
        "N" => owned(&NUMBERS),
        "B" => owned(&["true", "false"]),
        "D" if spelled.starts_with("time") && !spelled.starts_with("timestamp") => {
            owned(&["12:00", "18:30"])
        }
        "D" => owned(&["2026-01-01", "2026-06-01"]),
        "T" => owned(&["1 day", "2 hours"]),
        "I" => owned(&["10.0.0.1", "10.0.0.2"]),
        "U" if spelled == "uuid" => owned(&UUIDS),
        "U" if spelled.starts_with("json") => documents(literals),
        "A" => {
            let element = Column {
                category: column.element.clone().unwrap_or_else(|| "S".to_owned()),
                spelled: spelled.trim_end_matches("[]").to_owned(),
                labels: column.labels.clone(),
                ..column.blank()
            };
            let elements = pool(&element, literals);
            let quoted = |values: &[String]| {
                values
                    .iter()
                    .map(|value| {
                        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            };
            vec![
                "{}".to_owned(),
                format!("{{{}}}", quoted(&elements[..1])),
                format!("{{{}}}", quoted(&elements[..elements.len().min(2)])),
            ]
        }
        _ => texts(),
    }
}

impl Column {
    /// A column with nothing known about it but its name.
    fn blank(&self) -> Self {
        Self {
            name: self.name.clone(),
            spelled: String::new(),
            category: String::new(),
            nullable: true,
            generated: false,
            labels: Vec::new(),
            element: None,
        }
    }
}

/// JSON documents keyed by the schema's string literals.
fn documents(literals: &[String]) -> Vec<String> {
    let mut documents = vec!["{}".to_owned()];
    for value in [
        Value::String(TEXTS[0].to_owned()),
        Value::String(UUIDS[0].to_owned()),
        Value::from(1),
    ] {
        let object: Map<String, Value> = literals
            .iter()
            .map(|literal| (literal.clone(), value.clone()))
            .collect();
        documents.push(Value::Object(object).to_string());
    }
    documents
}

/// The columns of `relation` as the catalog describes them.
fn catalog_columns(
    connection: &mut PgConnection,
    relation: &str,
) -> Result<Vec<Column>, DieselError> {
    let described = diesel::sql_query(
        "SELECT COALESCE(jsonb_agg(jsonb_build_object( \
             'name', a.attname, \
             'spelled', format_type(a.atttypid, a.atttypmod), \
             'category', CAST(t.typcategory AS TEXT), \
             'nullable', NOT a.attnotnull, \
             'generated', a.attidentity <> '' OR a.attgenerated <> '', \
             'labels', (SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder) \
                        FROM pg_enum e \
                        WHERE e.enumtypid = COALESCE(NULLIF(t.typelem, 0), a.atttypid)), \
             'element', (SELECT CAST(et.typcategory AS TEXT) FROM pg_type et \
                         WHERE t.typcategory = 'A' AND et.oid = t.typelem) \
         ) ORDER BY a.attnum), '[]') AS row \
         FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid \
         WHERE a.attrelid = CAST($1 AS regclass) AND a.attnum > 0 AND NOT a.attisdropped",
    )
    .bind::<Text, _>(relation)
    .get_result::<JsonbRow>(connection)?
    .row;
    let text = |column: &Value, key: &str| column[key].as_str().unwrap_or_default().to_owned();
    Ok(described
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|column| Column {
            name: text(column, "name"),
            spelled: text(column, "spelled"),
            category: text(column, "category"),
            nullable: column["nullable"].as_bool().unwrap_or(true),
            generated: column["generated"].as_bool().unwrap_or(false),
            labels: column["labels"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter_map(|label| label.as_str().map(str::to_owned))
                .collect(),
            element: column["element"].as_str().map(str::to_owned),
        })
        .collect())
}

/// The foreign keys of `relation`.
fn foreign_keys(
    connection: &mut PgConnection,
    relation: &str,
) -> Result<Vec<ForeignKey>, DieselError> {
    let described = diesel::sql_query(
        "SELECT COALESCE(jsonb_agg(jsonb_build_object( \
             'columns', (SELECT jsonb_agg(a.attname ORDER BY k.position) \
                         FROM unnest(c.conkey) WITH ORDINALITY k(number, position) \
                         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.number), \
             'referenced', CAST(CAST(c.confrelid AS regclass) AS TEXT), \
             'targets', (SELECT jsonb_agg(a.attname ORDER BY k.position) \
                         FROM unnest(c.confkey) WITH ORDINALITY k(number, position) \
                         JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.number) \
         )), '[]') AS row \
         FROM pg_constraint c \
         WHERE c.contype = 'f' AND c.conrelid = CAST($1 AS regclass)",
    )
    .bind::<Text, _>(relation)
    .get_result::<JsonbRow>(connection)?
    .row;
    let names = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|name| name.as_str().map(str::to_owned))
            .collect()
    };
    Ok(described
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|key| ForeignKey {
            columns: names(&key["columns"]),
            referenced: key["referenced"].as_str().unwrap_or_default().to_owned(),
            targets: names(&key["targets"]),
        })
        .collect())
}

/// The distinct values of the columns `key` references, as text.
fn referenced(
    connection: &mut PgConnection,
    key: &ForeignKey,
) -> Result<Vec<Vec<Option<String>>>, DieselError> {
    let targets = key
        .targets
        .iter()
        .map(|target| format!("CAST({} AS TEXT)", identifier(target)))
        .collect::<Vec<_>>()
        .join(", ");
    // The catalog names the referenced table and columns at runtime.
    let described = diesel::sql_query(format!(
        "SELECT COALESCE(jsonb_agg(s.tuple), '[]') AS row \
         FROM (SELECT DISTINCT jsonb_build_array({targets}) AS tuple FROM {}) s",
        key.referenced
    ))
    .get_result::<JsonbRow>(connection)?
    .row;
    Ok(described
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|tuple| {
            tuple
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .collect())
}

/// The distinct single-quoted literals of `schema` up to 40 characters,
/// outside comments, in the order they first appear.
fn literals(schema: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut characters = schema.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '-' if characters.peek() == Some(&'-') => {
                for skipped in characters.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
            }
            '/' if characters.peek() == Some(&'*') => {
                let mut previous = ' ';
                for skipped in characters.by_ref() {
                    if previous == '*' && skipped == '/' {
                        break;
                    }
                    previous = skipped;
                }
            }
            '\'' => {
                let mut literal = String::new();
                while let Some(inner) = characters.next() {
                    if inner == '\'' {
                        if characters.peek() == Some(&'\'') {
                            characters.next();
                            literal.push('\'');
                            continue;
                        }
                        break;
                    }
                    literal.push(inner);
                }
                if (1..=40).contains(&literal.chars().count())
                    && !literal.contains(char::is_whitespace)
                    && !found.contains(&literal)
                {
                    found.push(literal);
                }
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_skip_comments_and_unescape_quotes() {
        assert_eq!(
            literals(
                "-- it's a comment\n\
                 CREATE POLICY p ON t USING (status = 'active' AND name = 'o''brien');\n\
                 /* don't */ SELECT 'two words', 'active';"
            ),
            ["active", "o'brien"]
        );
    }

    #[test]
    fn every_request_varies_one_setting_or_all_together() {
        let names = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        let values = ["x".to_owned(), "y".to_owned()];
        let requests = requests("app", &names, &values);
        let settings: Vec<Vec<(&str, &str)>> = requests
            .iter()
            .map(|request| {
                request
                    .settings
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect()
            })
            .collect();
        assert_eq!(
            settings,
            [
                vec![],
                vec![("a", "x")],
                vec![("a", "y")],
                vec![("b", "x")],
                vec![("b", "y")],
                vec![("a", "x"), ("b", "x")],
                vec![("a", "y"), ("b", "y")],
            ]
        );
    }
}
