//! rlsish as an rls-parity engine, answering a case's probes on its seeded
//! PostgreSQL 18 database, whose schema it reads through `pg_diesel` over the
//! connection each entry point takes.

use alloc::{
    borrow::ToOwned,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::ptr;

use diesel::{
    connection::SimpleConnection,
    pg::PgConnection,
    prelude::*,
    result::{DatabaseErrorInformation, Error as DieselError},
    sql_types::{Array, Bool, Jsonb, Nullable, Text},
};
use pg_diesel::{
    PgDieselDatabase,
    database::{PgDatabaseBuildError, PgDieselDatabaseBuilder},
    model_metadata::PgTable,
    schema::pg_catalog::pg_namespace::pg_namespace,
};
use serde_json::Value;
use sql_traits::{
    parity::{
        Answer as ParityAnswer, Case, EngineAnswer, MissingKeyColumn, RecordedAnswer, Shape, Table,
        Write, identifier,
    },
    prelude::*,
};

use crate::{
    Answer, Image, Reads, Request, Residual, ResidualGate, SetGates, SetResidual, Statement,
    WriteResidual,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE},
    reads,
};

mod sql {
    use diesel::sql_types::{Bool, Text};

    #[diesel::declare_sql_function]
    extern "SQL" {
        fn set_config(name: Text, value: Text, local: Bool) -> Text;
        fn current_database() -> Text;
    }
}

/// Reads every schema of the database `connection` reaches but PostgreSQL's
/// own, in one `REPEATABLE READ READ ONLY` transaction.
fn catalog(connection: &mut PgConnection) -> Result<PgDieselDatabase, PgDatabaseBuildError> {
    connection
        .build_transaction()
        .repeatable_read()
        .read_only()
        .run(|connection| {
            let database =
                diesel::select(sql::current_database()).get_result::<String>(connection)?;
            let schemas = pg_namespace::table
                .select(pg_namespace::nspname)
                .filter(
                    pg_namespace::nspname
                        .not_like("pg\\_%")
                        .and(pg_namespace::nspname.ne("information_schema")),
                )
                .load::<String>(connection)?;
            PgDieselDatabase::try_from(
                PgDieselDatabaseBuilder::default()
                    .connection(connection)
                    .catalog(database)
                    .schemas(schemas),
            )
        })
}

mod sweep;

pub use sweep::{Answerer, SWEEP_ROLE, Sweep, WrongAnswer, sweep, swept_schema};

/// One row as `to_jsonb` spells it.
#[derive(QueryableByName)]
struct JsonbRow {
    #[diesel(sql_type = Jsonb)]
    row: Value,
}

/// A gate's answer.
#[derive(QueryableByName)]
struct Pass {
    #[diesel(sql_type = Bool)]
    passes: bool,
}

/// One row a caller's statement reaches, to be answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The caller's name.
    pub caller: String,
    /// The row, its table name and key joined by a colon.
    pub row: String,
    /// The statement the caller runs, spelled as the case's tables spell it.
    pub statement: String,
}

impl From<&RecordedAnswer> for Probe {
    fn from(recorded: &RecordedAnswer) -> Self {
        Self {
            caller: recorded.caller.clone(),
            row: recorded.row.clone(),
            statement: recorded.statement.clone(),
        }
    }
}

/// A probe rlsish settled without PostgreSQL, where the residual it renders
/// answers otherwise on PostgreSQL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contradiction {
    /// The probe.
    pub probe: Probe,
    /// rlsish's answer.
    pub local: Answer,
    /// PostgreSQL's answer for the residual.
    pub residual: Answer,
}

/// rlsish's run of one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    /// Why rlsish refuses part of the schema, absent when it judges every
    /// table the case declares.
    pub refusal: Option<String>,
    /// One answer per probe, in the probes' order.
    pub answers: Vec<EngineAnswer>,
    /// How many probes rlsish settled without PostgreSQL.
    pub settled: usize,
    /// Compiled gate evaluations checked against the engine.
    pub compiled: usize,
    /// Gate evaluations using the engine fallback.
    pub fallback: usize,
    /// Every settled probe whose residual PostgreSQL answers otherwise.
    pub contradictions: Vec<Contradiction>,
}

/// Why a case could not be replayed at all. A failure confined to one probe
/// is that probe's [`ParityAnswer::Error`] instead.
#[derive(Debug, thiserror::Error)]
pub enum ParityError {
    /// The case's database refused a query the replay needs.
    #[error(transparent)]
    Database(#[from] DieselError),
    /// The case's database refused a connection.
    #[error(transparent)]
    Connection(#[from] diesel::ConnectionError),
    /// A seeded or inserted row lacks a key column.
    #[error(transparent)]
    Key(#[from] MissingKeyColumn),
    /// rlsish could not render a residual.
    #[error(transparent)]
    Rlsish(#[from] crate::Error),
    /// rlsish could not read the schema.
    #[error("rlsish cannot read the schema: {0}")]
    Unread(String),
    /// The settings the schema reads make no deployment.
    #[error(transparent)]
    Deployment(#[from] sql_traits::errors::DeploymentError),
}

/// Answer `probes` of `case` under `deployment`, `connection` reaching the
/// case's seeded database as a role that may `SET ROLE` to every caller.
///
/// Each probe's statement is matched by its exact text against the case's
/// reads and writes as `sql_traits::parity::Table` spells them, and its row by
/// the key of a seeded row or of an insert's row. A probe naming no such
/// caller, statement or row, or one rlsish cannot judge, is answered
/// [`ParityAnswer::Error`]. Every probe is also answered by its residual on
/// PostgreSQL, so a settled answer the residual contradicts is reported.
///
/// # Errors
///
/// Returns a [`ParityError`] when the seeded rows cannot be read or a
/// residual cannot run.
pub fn replay(
    case: &Case,
    deployment: &Deployment,
    probes: impl IntoIterator<Item = Probe>,
    connection: &mut PgConnection,
) -> Result<Replay, ParityError> {
    let probes: Vec<Probe> = probes.into_iter().collect();
    let schema = match catalog(connection) {
        Ok(schema) => schema,
        Err(error) => {
            let reason = error.to_string();
            return Ok(Replay {
                answers: probes
                    .into_iter()
                    .map(|probe| answered(probe, ParityAnswer::Refused(reason.clone())))
                    .collect(),
                refusal: Some(reason),
                settled: 0,
                compiled: 0,
                fallback: 0,
                contradictions: Vec::new(),
            });
        }
    };
    let refusal = case
        .config
        .tables
        .iter()
        .find(|table| lookup(&schema, table).is_none())
        .map(refused);
    let mut run = Run {
        case,
        schema: &schema,
        deployment,
        targets: targets(case, connection)?,
        connection,
        settled: 0,
        compiled: 0,
        fallback: 0,
        contradictions: Vec::new(),
    };
    let verdicts = probes
        .iter()
        .map(|probe| run.verdict(probe))
        .collect::<Result<Vec<_>, _>>()?;
    let aborts: BTreeMap<(&str, &str), &Outcome> = probes
        .iter()
        .zip(&verdicts)
        .filter_map(|(probe, verdict)| match verdict {
            Verdict::Answered { outcome, .. } if matches!(outcome, Outcome::Raised { .. }) => {
                Some(((probe.caller.as_str(), probe.statement.as_str()), outcome))
            }
            _ => None,
        })
        .collect();
    let answers = probes
        .iter()
        .zip(&verdicts)
        .map(|(probe, verdict)| {
            let answer = match verdict {
                // A raise on any row aborts the statement on every row.
                Verdict::Answered { outcome, reads } => aborts
                    .get(&(probe.caller.as_str(), probe.statement.as_str()))
                    .copied()
                    .unwrap_or(outcome)
                    .answer(*reads),
                Verdict::Failed(reason) => ParityAnswer::Error(reason.clone()),
                Verdict::Refused(reason) => ParityAnswer::Refused(reason.clone()),
            };
            answered(probe.clone(), answer)
        })
        .collect();
    Ok(Replay {
        refusal,
        answers,
        settled: run.settled,
        compiled: run.compiled,
        fallback: run.fallback,
        contradictions: run.contradictions,
    })
}

fn answered(probe: Probe, answer: ParityAnswer) -> EngineAnswer {
    EngineAnswer {
        caller: probe.caller,
        row: probe.row,
        statement: probe.statement,
        answer,
    }
}

/// The schema's table the case declares, absent when the name is no table.
fn lookup<'s>(schema: &'s PgDieselDatabase, table: &Table) -> Option<&'s PgTable> {
    schema
        .tables()
        .find(|candidate| candidate.stored_table_name() == table.name)
}

/// Why rlsish refuses a declared name that is no table.
fn refused(table: &Table) -> String {
    format!("rlsish judges tables and `{}` is none", table.name)
}

/// What a statement does to a row, with PostgreSQL's message for a raise.
#[derive(Clone, Debug)]
enum Outcome {
    Allowed,
    Filtered,
    Raised { sqlstate: String, message: String },
}

impl Outcome {
    /// `answer` of a statement on `table`, a raise spelled as PostgreSQL
    /// reported it in `messages`, or as PostgreSQL reports it where
    /// `messages` does not hold it.
    fn of(answer: Answer, messages: &BTreeMap<String, String>, table: &str) -> Self {
        match answer {
            Answer::Allowed | Answer::Undecided | Answer::PlanDependent(_) => Self::Allowed,
            Answer::Filtered => Self::Filtered,
            Answer::Raised(sqlstate) => {
                let message = match (messages.get(&sqlstate), sqlstate.as_str()) {
                    (Some(message), _) => message.clone(),
                    (None, INSUFFICIENT_PRIVILEGE) => {
                        format!("permission denied for table {table}")
                    }
                    (None, INFINITE_RECURSION) => {
                        format!("infinite recursion detected in policy for relation \"{table}\"")
                    }
                    (None, other) => other.to_owned(),
                };
                Self::Raised { sqlstate, message }
            }
        }
    }

    /// The answer rls-parity records for a read, or for a write.
    fn answer(&self, reads: bool) -> ParityAnswer {
        match (self, reads) {
            (Self::Allowed, true) => ParityAnswer::Visible,
            (Self::Filtered, true) => ParityAnswer::Hidden,
            (Self::Raised { message, .. }, true) => ParityAnswer::Error(message.clone()),
            (Self::Allowed, false) => ParityAnswer::Changed,
            (Self::Filtered, false) => ParityAnswer::Skipped,
            (Self::Raised { sqlstate, .. }, false) => ParityAnswer::Rejected(sqlstate.clone()),
        }
    }
}

/// What rlsish answers for one probe.
enum Verdict {
    Answered { outcome: Outcome, reads: bool },
    Failed(String),
    Refused(String),
}

/// The row versions one statement judges on one row.
struct Target<'c> {
    table: &'c Table,
    shape: Shape,
    write: Option<&'c Write>,
    existing: Option<Value>,
    resulting: Option<Value>,
}

impl Target<'_> {
    fn images(
        &self,
        connection: &mut PgConnection,
        schema: &PgDieselDatabase,
        table: &PgTable,
    ) -> Result<[Option<Image>; 2], ParityError> {
        let columns: Vec<String> = table
            .columns(schema)
            .map_err(crate::Error::from)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let relation = identifier(&self.table.name);
        let mut image_of = |row: Option<&Value>| {
            row.map(|row| image(connection, &relation, &columns, row))
                .transpose()
        };
        Ok([
            image_of(self.existing.as_ref())?,
            image_of(self.resulting.as_ref())?,
        ])
    }

    /// The existing and the resulting row of `images` as `residual` of
    /// `statement` binds them, a write residual binding the row the write
    /// hands its triggers, since it runs them itself.
    fn literals(
        &self,
        connection: &mut PgConnection,
        schema: &PgDieselDatabase,
        table: &PgTable,
        statement: Statement<'_>,
        residual: &Residual,
        [existing, resulting]: [Option<&Image>; 2],
    ) -> Result<[Option<String>; 2], ParityError> {
        let literal = |image: Option<&Image>, written| {
            image
                .map(|image| ResidualGate::row(schema, table, image, written))
                .transpose()
        };
        let handed = match residual {
            Residual::Written(_) => self.handed(connection, schema, table)?,
            _ => None,
        };
        Ok([
            literal(existing, None)?,
            literal(handed.as_ref().or(resulting), Some(statement))?,
        ])
    }

    /// The row the write hands its `BEFORE` row triggers, the insert's values
    /// or the existing row with the update's assignments, absent for a
    /// statement that writes no row.
    fn handed(
        &self,
        connection: &mut PgConnection,
        schema: &PgDieselDatabase,
        table: &PgTable,
    ) -> Result<Option<Image>, ParityError> {
        let Some(write) = self.write else {
            return Ok(None);
        };
        let row = match (write.shape, &self.existing) {
            (Shape::Insert, _) => write.row.clone(),
            (Shape::Update | Shape::UpdateWithoutWhere, Some(Value::Object(existing))) => {
                let mut row: BTreeMap<String, Value> = existing.clone().into_iter().collect();
                row.extend(write.set.clone());
                row
            }
            _ => return Ok(None),
        };
        let columns: Vec<String> = table
            .columns(schema)
            .map_err(crate::Error::from)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let row = Value::Object(row.into_iter().collect());
        Ok(Some(image(
            connection,
            &identifier(&self.table.name),
            &columns,
            &row,
        )?))
    }
}

/// The columns a target's statement reads, sets and inserts.
struct Reached<'t> {
    key: Vec<&'t str>,
    read: Vec<&'t str>,
    sets: Vec<&'t str>,
    inserted: Vec<&'t str>,
}

impl<'t> Reached<'t> {
    fn of(target: &'t Target<'_>) -> Self {
        let names = |names: Option<Vec<&'t str>>| names.unwrap_or_default();
        Self {
            key: target.table.key.iter().map(String::as_str).collect(),
            read: target.table.columns.iter().map(String::as_str).collect(),
            sets: names(
                target
                    .write
                    .map(|write| write.set.keys().map(String::as_str).collect()),
            ),
            inserted: names(
                target
                    .write
                    .map(|write| write.row.keys().map(String::as_str).collect()),
            ),
        }
    }

    fn statement(&self, shape: Shape) -> Statement<'_> {
        match shape {
            Shape::Select => Statement::Select {
                columns: &self.read,
            },
            Shape::SelectForUpdate => Statement::SelectLocking {
                columns: &self.read,
            },
            Shape::Insert => Statement::Insert {
                columns: &self.inserted,
            },
            Shape::Update => Statement::Update {
                reads: &self.key,
                sets: &self.sets,
            },
            Shape::UpdateWithoutWhere => Statement::Update {
                reads: &[],
                sets: &self.sets,
            },
            Shape::Delete => Statement::Delete { reads: &self.key },
        }
    }
}

/// Every statement and row the case measures, keyed by statement and row.
fn targets<'c>(
    case: &'c Case,
    connection: &mut PgConnection,
) -> Result<BTreeMap<(String, String), Target<'c>>, ParityError> {
    let mut targets = BTreeMap::new();
    for table in &case.config.tables {
        let rows = rows(connection, &table.name)?;
        let row_of = |row: &Value| -> Result<String, MissingKeyColumn> {
            Ok(format!(
                "{}:{}",
                table.name,
                table.row_key(|column| row.get(column))?
            ))
        };
        for shape in case.reads(table) {
            for row in &rows {
                targets.insert(
                    (table.statement(shape), row_of(row)?),
                    Target {
                        table,
                        shape,
                        write: None,
                        existing: Some(row.clone()),
                        resulting: None,
                    },
                );
            }
        }
        for write in case.writes().filter(|write| write.table == table.name) {
            let target = |existing: Option<&Value>, resulting| Target {
                table,
                shape: write.shape,
                write: Some(write),
                existing: existing.cloned(),
                resulting,
            };
            match write.shape {
                Shape::Insert => {
                    let row = Value::Object(
                        write
                            .row
                            .iter()
                            .map(|(column, value)| (column.clone(), value.clone()))
                            .collect(),
                    );
                    let resulting = resulting(connection, &table.resulting_statement(write, None))?;
                    targets.insert(
                        (table.write_statement(write, None), row_of(&row)?),
                        target(None, resulting),
                    );
                }
                Shape::UpdateWithoutWhere => {
                    for row in &rows {
                        let resulting =
                            resulting(connection, &table.resulting_statement(write, Some(row)))?;
                        targets.insert(
                            (table.write_statement(write, None), row_of(row)?),
                            target(Some(row), resulting),
                        );
                    }
                }
                _ => {
                    for row in &rows {
                        let resulting = if write.shape == Shape::Update {
                            resulting(connection, &table.resulting_statement(write, Some(row)))?
                        } else {
                            None
                        };
                        targets.insert(
                            (table.write_statement(write, Some(row)), row_of(row)?),
                            target(Some(row), resulting),
                        );
                    }
                }
            }
        }
    }
    Ok(targets)
}

/// Every row of `table` as the owner reads it.
fn rows(connection: &mut PgConnection, table: &str) -> Result<Vec<Value>, DieselError> {
    // The case names the table at runtime, so no `table!` schema exists for it.
    Ok(diesel::sql_query(format!(
        "SELECT to_jsonb(t) AS row FROM {} t",
        identifier(table)
    ))
    .load::<JsonbRow>(connection)?
    .into_iter()
    .map(|row| row.row)
    .collect())
}

/// The row the owner's `statement` returns, rolled back, absent when the
/// owner's write fails.
fn resulting(connection: &mut PgConnection, statement: &str) -> Result<Option<Value>, DieselError> {
    connection.batch_execute("BEGIN")?;
    // The case's write is runtime fixture data.
    let rows = diesel::sql_query(statement).load::<JsonbRow>(connection);
    connection.batch_execute("ROLLBACK")?;
    Ok(rows
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .map(|row| row.row))
}

/// `row` of `relation`, already quoted, as each column's text output spells it.
fn image(
    connection: &mut PgConnection,
    relation: &str,
    columns: &[String],
    row: &Value,
) -> Result<Image, DieselError> {
    let pairs = columns
        .iter()
        .map(|column| {
            format!(
                "'{}', CAST(r.{} AS TEXT)",
                column.replace('\'', "''"),
                identifier(column)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    // The case names the table and its columns at runtime.
    let text = diesel::sql_query(format!(
        "SELECT jsonb_build_object({pairs}) AS row \
         FROM jsonb_populate_record(CAST(NULL AS {relation}), $1) r"
    ))
    .bind::<Jsonb, _>(row)
    .get_result::<JsonbRow>(connection)?;
    let Value::Object(values) = text.row else {
        return Ok(Image::default());
    };
    Ok(values
        .into_iter()
        .map(|(column, value)| (column, value.as_str().map(str::to_owned)))
        .collect())
}

/// One case's replay in progress.
struct Run<'r, 'c> {
    case: &'c Case,
    schema: &'r PgDieselDatabase,
    deployment: &'r Deployment,
    targets: BTreeMap<(String, String), Target<'c>>,
    connection: &'r mut PgConnection,
    settled: usize,
    compiled: usize,
    fallback: usize,
    contradictions: Vec<Contradiction>,
}

impl Run<'_, '_> {
    /// rlsish's answer for `probe`, checked against its residual on PostgreSQL.
    fn verdict(&mut self, probe: &Probe) -> Result<Verdict, ParityError> {
        let Some(caller) = self
            .case
            .config
            .callers
            .iter()
            .find(|caller| caller.name == probe.caller)
        else {
            return Ok(Verdict::Failed(format!("no caller `{}`", probe.caller)));
        };
        let Some(target) = self
            .targets
            .get(&(probe.statement.clone(), probe.row.clone()))
        else {
            return Ok(Verdict::Failed(format!(
                "no row `{}` for `{}`",
                probe.row, probe.statement
            )));
        };
        let Some(table) = lookup(self.schema, target.table) else {
            return Ok(Verdict::Refused(refused(target.table)));
        };
        let name = target.table.name.as_str();
        let reached = Reached::of(target);
        let statement = reached.statement(target.shape);
        let [existing, resulting] = target.images(self.connection, self.schema, table)?;
        let request = Request {
            role: caller.role.clone(),
            settings: caller.settings.clone(),
        };
        let judge = match crate::Judge::new(
            self.schema,
            self.deployment,
            table,
            statement,
            &request.role,
        ) {
            Ok(judge) => judge,
            Err(error) => return Ok(Verdict::Failed(error.to_string())),
        };
        let requested = match judge.request(&request) {
            Ok(requested) => requested,
            Err(error) => return Ok(Verdict::Failed(error.to_string())),
        };
        let (compiled, fallback) =
            requested.check_compiled(existing.as_ref(), resulting.as_ref())?;
        self.compiled += compiled;
        self.fallback += fallback;
        let existing_row = existing.as_ref().map(|image| judge.image(image));
        let resulting_row = resulting.as_ref().map(|image| judge.image(image));
        let local = match requested.answer(existing_row.as_ref(), resulting_row.as_ref()) {
            Ok(local) => local,
            Err(error) => return Ok(Verdict::Failed(error.to_string())),
        };
        let residual = match crate::residual(self.schema, table, statement, &caller.role) {
            Ok(residual) => residual,
            Err(error) => return Ok(Verdict::Failed(error.to_string())),
        };
        let rows = target.literals(
            self.connection,
            self.schema,
            table,
            statement,
            &residual,
            [existing.as_ref(), resulting.as_ref()],
        )?;
        let Some(Answered {
            answer: postgres,
            messages,
        }) = run(self.connection, &residual, &request, &rows)?
        else {
            return Ok(Verdict::Failed(format!(
                "the table owner's `{}` produces no row",
                probe.statement
            )));
        };
        if let Answer::PlanDependent(answers) = &postgres {
            return Ok(Verdict::Failed(format!(
                "PostgreSQL's plan picks among {answers:?}"
            )));
        }
        let reads = target.shape.reads();
        if local == Answer::Undecided {
            return Ok(Verdict::Answered {
                outcome: Outcome::of(postgres, &messages, name),
                reads,
            });
        }
        self.settled += 1;
        if !postgres.admits(&local) {
            self.contradictions.push(Contradiction {
                probe: probe.clone(),
                local: local.clone(),
                residual: postgres,
            });
        }
        Ok(Verdict::Answered {
            outcome: Outcome::of(local, &messages, name),
            reads,
        })
    }
}

/// What PostgreSQL answers for `residual` when `request` acts, `rows` being
/// the existing and the resulting row's literals, with PostgreSQL's message
/// for each SQLSTATE raised, absent when a gate needs a row version not
/// supplied.
fn run(
    connection: &mut PgConnection,
    residual: &Residual,
    request: &Request,
    rows: &[Option<String>; 2],
) -> Result<Option<Answered>, DieselError> {
    connection.batch_execute("BEGIN")?;
    let answer = (|| {
        connection.batch_execute(&format!("SET LOCAL ROLE {}", identifier(&request.role)))?;
        for (name, value) in &request.settings {
            diesel::select(sql::set_config(name, value, true)).get_result::<String>(connection)?;
        }
        postgres_answer(
            connection,
            residual,
            [rows[0].as_deref(), rows[1].as_deref()],
        )
    })();
    connection.batch_execute("ROLLBACK")?;
    answer
}

/// A change in what a caller sees that no read of the deleted row's table
/// concerns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uncovered {
    /// The caller whose view changed.
    pub caller: String,
    /// The deleted row's table.
    pub deleted_from: String,
    /// The deleted row as `to_jsonb` spells it.
    pub deleted: String,
    /// The table whose visible rows changed.
    pub table: String,
}

/// rlsish's check of one case's reads against the rows its deletions flip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flips {
    /// Why rlsish refuses part of the schema, as [`Replay::refusal`] says it,
    /// absent when it judges every table the case declares.
    pub refusal: Option<String>,
    /// Every change in a caller's view that no read concerns.
    pub uncovered: Vec<Uncovered>,
}

/// What one caller sees in one table.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    /// The rows as `to_jsonb` spells them.
    Rows(BTreeSet<String>),
    /// The SQLSTATE the read raises.
    Raised(String),
}

/// One caller's request, with the reads the `SELECT` policies of each
/// declared table make for it.
struct Watcher<'s> {
    name: &'s str,
    request: Request,
    reads: Vec<Reads>,
}

/// Every change in what a caller of `case` sees in a declared table, when one
/// row of a table rlsish's reads list is deleted, that no read of that table
/// concerns for the caller.
///
/// Each row is deleted alone inside a transaction rolled back afterwards,
/// with triggers and foreign keys off, so that only its own absence counts.
/// Deleting a row is the reverse of inserting it into the database without
/// it, so the deletions cover inserts as well. `connection` must reach the
/// case's seeded database as a superuser.
///
/// A schema that does not parse, or a declared name that is no table, is
/// [`Flips::refusal`] as [`replay`] reports it, and the tables rlsish judges
/// are still checked. A caller acting as a role the schema does not declare
/// is skipped, as `replay` answers its probes [`ParityAnswer::Error`].
///
/// # Errors
///
/// Returns a [`ParityError`] when rlsish cannot list a table's reads for a
/// declared role, or the database refuses a query the check needs.
pub fn flips(
    case: &Case,
    deployment: &Deployment,
    connection: &mut PgConnection,
) -> Result<Flips, ParityError> {
    let schema = match catalog(connection) {
        Ok(schema) => schema,
        Err(error) => {
            return Ok(Flips {
                refusal: Some(error.to_string()),
                uncovered: Vec::new(),
            });
        }
    };
    let mut refusal = None;
    let mut declared: Vec<&PgTable> = Vec::new();
    for table in &case.config.tables {
        match lookup(&schema, table) {
            Some(found) => declared.push(found),
            None => {
                refusal.get_or_insert_with(|| refused(table));
            }
        }
    }
    let watchers = watchers(case, &schema, &declared)?;
    let mut read: Vec<&PgTable> = Vec::new();
    for each in watchers
        .iter()
        .flat_map(|watcher| watcher.reads.iter().flat_map(Reads::reads))
    {
        if !read.iter().any(|table| each.reads(*table)) {
            read.push(each.resolved(&schema)?);
        }
    }
    connection.batch_execute("BEGIN")?;
    let before = seen(connection, &watchers, &declared);
    connection.batch_execute("ROLLBACK")?;
    let before = before?;
    let mut uncovered = Vec::new();
    for table in read {
        let relation = qualified(table);
        let columns: Vec<String> = table
            .columns(&schema)
            .map_err(crate::Error::from)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        // The schema names the table at runtime, so no `table!` exists for it.
        let rows = diesel::sql_query(format!(
            "SELECT CAST(ctid AS TEXT) AS ctid, to_jsonb(t) AS row FROM {relation} t"
        ))
        .load::<Located>(connection)?;
        for row in rows {
            connection.batch_execute("BEGIN; SET LOCAL session_replication_role = replica")?;
            // The schema names the table at runtime, so no `table!` exists for it.
            let after = diesel::sql_query(format!(
                "DELETE FROM {relation} WHERE ctid = CAST($1 AS tid)"
            ))
            .bind::<Text, _>(&row.ctid)
            .execute(connection)
            .and_then(|_| seen(connection, &watchers, &declared));
            connection.batch_execute("ROLLBACK")?;
            let after = after?;
            let deleted = row.row.to_string();
            let image = image(connection, &relation, &columns, &row.row)?;
            for (watcher, (before, after)) in watchers.iter().zip(before.iter().zip(&after)) {
                for (position, (before, after)) in before.iter().zip(after).enumerate() {
                    let unchanged = match (before, after) {
                        (Seen::Rows(before), Seen::Rows(after))
                            if ptr::eq(declared[position], table) =>
                        {
                            before.iter().filter(|seen| **seen != deleted).eq(after)
                        }
                        _ => before == after,
                    };
                    if unchanged {
                        continue;
                    }
                    let mut covered = false;
                    for each in watcher.reads[position].reads() {
                        if each.reads(table)
                            && each.concerns(&schema, deployment, &watcher.request, &image)?
                        {
                            covered = true;
                            break;
                        }
                    }
                    if !covered {
                        uncovered.push(Uncovered {
                            caller: watcher.name.to_owned(),
                            deleted_from: table.stored_table_name().into_owned(),
                            deleted: deleted.clone(),
                            table: declared[position].stored_table_name().into_owned(),
                        });
                    }
                }
            }
        }
    }
    Ok(Flips { refusal, uncovered })
}

/// The callers of `case` acting as a role `schema` declares, each with the
/// reads the `SELECT` policies of every table of `declared` make for it.
fn watchers<'s>(
    case: &'s Case,
    schema: &'s PgDieselDatabase,
    declared: &[&'s PgTable],
) -> Result<Vec<Watcher<'s>>, crate::Error> {
    case.config
        .callers
        .iter()
        .filter(|caller| schema.role(&caller.role).is_some())
        .map(|caller| {
            let reads = declared
                .iter()
                .map(|table| {
                    reads(
                        schema,
                        table,
                        Statement::Select { columns: &[] },
                        &caller.role,
                    )
                })
                .collect::<Result<_, _>>()?;
            Ok(Watcher {
                name: &caller.name,
                request: Request {
                    role: caller.role.clone(),
                    settings: caller.settings.clone(),
                },
                reads,
            })
        })
        .collect()
}

/// One row with its physical location.
#[derive(QueryableByName)]
struct Located {
    #[diesel(sql_type = Text)]
    ctid: String,
    #[diesel(sql_type = Jsonb)]
    row: Value,
}

/// What each watcher sees in each of `tables`, read inside the open
/// transaction, each watcher's role and settings undone after its reads.
fn seen(
    connection: &mut PgConnection,
    watchers: &[Watcher<'_>],
    tables: &[&PgTable],
) -> Result<Vec<Vec<Seen>>, DieselError> {
    let mut seen = Vec::with_capacity(watchers.len());
    for watcher in watchers {
        connection.batch_execute("SAVEPOINT watcher")?;
        connection.batch_execute(&format!(
            "SET LOCAL ROLE {}",
            identifier(&watcher.request.role)
        ))?;
        for (name, value) in &watcher.request.settings {
            diesel::select(sql::set_config(name, value, true)).get_result::<String>(connection)?;
        }
        let mut tables_seen = Vec::with_capacity(tables.len());
        for table in tables {
            connection.batch_execute("SAVEPOINT read")?;
            // The schema names the table at runtime, so no `table!` exists for it.
            let rows = diesel::sql_query(format!(
                "SELECT to_jsonb(t) AS row FROM {} t",
                qualified(table)
            ))
            .load::<JsonbRow>(connection);
            tables_seen.push(match rows {
                Ok(rows) => {
                    connection.batch_execute("RELEASE SAVEPOINT read")?;
                    Seen::Rows(rows.into_iter().map(|row| row.row.to_string()).collect())
                }
                Err(DieselError::DatabaseError(_, information)) => {
                    connection.batch_execute("ROLLBACK TO SAVEPOINT read")?;
                    Seen::Raised(
                        information
                            .sqlstate()
                            .map_or_else(|| "XX000".to_owned(), |state| state.as_str().to_owned()),
                    )
                }
                Err(error) => return Err(error),
            });
        }
        connection.batch_execute("ROLLBACK TO SAVEPOINT watcher")?;
        seen.push(tables_seen);
    }
    Ok(seen)
}

/// A table's stored name as a statement writes it, quoted and
/// schema-qualified when the schema names one.
fn qualified(table: &PgTable) -> String {
    let name = identifier(&table.stored_table_name());
    match table.stored_table_schema() {
        Some(schema) => format!("{}.{name}", identifier(&schema)),
        None => name,
    }
}

/// A caller one set statement answers otherwise than its own residual does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMismatch {
    /// The caller.
    pub caller: String,
    /// The table read.
    pub table: String,
    /// The row as `to_jsonb` spells it.
    pub row: String,
    /// The set statement's answer.
    pub set: Answer,
    /// The caller's own residual's answer.
    pub alone: Answer,
}

/// How one case's set statements compare with its per-caller residuals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetComparison {
    /// How many caller answers a set statement gave and a residual also gave.
    pub compared: usize,
    /// Every caller whose two answers differ.
    pub mismatches: Vec<SetMismatch>,
}

/// Compares, for every seeded row of every declared table, each caller's
/// answer to a `SELECT` from one [`set_residual`](crate::set_residual)
/// statement per group of callers with its own [`residual`](crate::residual).
///
/// A group whose statement errors is left to the per-caller statements and
/// is not compared when a member's own statement raises. Otherwise each
/// member counts as a mismatch answered by the error's SQLSTATE.
///
/// # Errors
///
/// Returns a [`ParityError`] when rlsish cannot answer the schema or
/// PostgreSQL fails outside a statement under test.
pub fn sets(case: &Case, connection: &mut PgConnection) -> Result<SetComparison, ParityError> {
    let mut comparison = SetComparison::default();
    let Ok(schema) = catalog(connection) else {
        return Ok(comparison);
    };
    for declared in &case.config.tables {
        let Some(table) = lookup(&schema, declared) else {
            continue;
        };
        let columns: Vec<String> = table
            .columns(&schema)
            .map_err(crate::Error::from)?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let read: Vec<&str> = declared.columns.iter().map(String::as_str).collect();
        let statement = Statement::Select { columns: &read };
        let relation = identifier(&declared.name);
        let seeded = rows(connection, &declared.name)?;
        let mut roles: Vec<&str> = case
            .config
            .callers
            .iter()
            .filter(|caller| schema.role(&caller.role).is_some())
            .map(|caller| caller.role.as_str())
            .collect();
        roles.sort_unstable();
        roles.dedup();
        for role in roles {
            let callers: Vec<_> = case
                .config
                .callers
                .iter()
                .filter(|caller| caller.role == role)
                .collect();
            let requests: Vec<Request> = callers
                .iter()
                .map(|caller| Request {
                    role: caller.role.clone(),
                    settings: caller.settings.clone(),
                })
                .collect();
            let residual = crate::residual(&schema, table, statement, role)?;
            let SetResidual::Gates(set) = crate::set_residual(&schema, table, statement, role)?
            else {
                continue;
            };
            for row in &seeded {
                let literal = ResidualGate::row(
                    &schema,
                    table,
                    &image(connection, &relation, &columns, row)?,
                    None,
                )?;
                let rows = [Some(literal.clone()), None];
                let mut alone = Vec::with_capacity(requests.len());
                for request in &requests {
                    alone.push(
                        run(connection, &residual, request, &rows)?.map(|answered| answered.answer),
                    );
                }
                for group in set.groups(&requests) {
                    let members: Vec<&Request> =
                        group.iter().map(|position| &requests[*position]).collect();
                    let answers = match run_set(connection, &set, &members, &literal)? {
                        Ok(answers) => answers,
                        // A member whose own statement raises raises the group's too.
                        Err(_)
                            if group.iter().any(|position| {
                                matches!(alone[*position], Some(Answer::Raised(_)))
                            }) =>
                        {
                            continue;
                        }
                        Err(sqlstate) => vec![Answer::Raised(sqlstate); group.len()],
                    };
                    for (position, answer) in group.iter().zip(answers) {
                        let Some(own) = &alone[*position] else {
                            continue;
                        };
                        comparison.compared += 1;
                        if *own != answer {
                            comparison.mismatches.push(SetMismatch {
                                caller: callers[*position].name.clone(),
                                table: declared.name.clone(),
                                row: row.to_string(),
                                set: answer,
                                alone: own.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(comparison)
}

/// What one set statement per clause answers for `requests`, which share a
/// group, the row bound as `row`, or the SQLSTATE a statement raises.
fn run_set(
    connection: &mut PgConnection,
    set: &SetGates,
    requests: &[&Request],
    row: &str,
) -> Result<Result<Vec<Answer>, String>, DieselError> {
    let Some(first) = requests.first() else {
        return Ok(Ok(Vec::new()));
    };
    let bindings = set.bindings(requests);
    connection.batch_execute("BEGIN")?;
    let answered = (|| {
        connection.batch_execute(&format!("SET LOCAL ROLE {}", identifier(&first.role)))?;
        for (name, value) in set.shared(first) {
            diesel::select(sql::set_config(name, value, true)).get_result::<String>(connection)?;
        }
        let mut planned: Vec<Result<(), String>> = Vec::with_capacity(requests.len());
        for (position, request) in requests.iter().enumerate() {
            let earlier = requests[..position]
                .iter()
                .position(|earlier| earlier.settings == request.settings);
            let answer = match (earlier, set.planning()) {
                (Some(earlier), _) => planned[earlier].clone(),
                (None, None) => Ok(()),
                (None, Some(planning)) => planned_under(connection, planning, request)?,
            };
            planned.push(answer);
        }
        let mut passes = Vec::with_capacity(set.gates().len());
        for gate in set.gates() {
            let mut clauses = Vec::with_capacity(gate.clauses.len());
            for clause in &gate.clauses {
                // The clause is SQL rlsish renders from the schema at runtime.
                let mut query = diesel::sql_query(clause.as_str())
                    .into_boxed()
                    .bind::<Text, _>(row);
                for array in &bindings {
                    query = query.bind::<Array<Nullable<Text>>, _>(array.clone());
                }
                clauses.push(
                    query
                        .load::<Pass>(connection)?
                        .into_iter()
                        .map(|pass| pass.passes)
                        .collect(),
                );
            }
            passes.push(clauses);
        }
        Ok::<_, DieselError>((planned, passes))
    })();
    connection.batch_execute("ROLLBACK")?;
    match answered {
        Ok((planned, passes)) => Ok(Ok(set.answers(&planned, &passes))),
        Err(DieselError::DatabaseError(_, information)) => Ok(Err(sqlstate(information.as_ref()))),
        Err(error) => Err(error),
    }
}

/// What `planning` answers with `request`'s settings set, behind a savepoint
/// that drops them after.
fn planned_under(
    session: &mut PgConnection,
    planning: &str,
    request: &Request,
) -> Result<Result<(), String>, DieselError> {
    session.batch_execute("SAVEPOINT rlsish_planning")?;
    let planned = (|| {
        for (name, value) in &request.settings {
            diesel::select(sql::set_config(name, value, true)).get_result::<String>(session)?;
        }
        session.batch_execute(planning)
    })();
    session.batch_execute("ROLLBACK TO SAVEPOINT rlsish_planning")?;
    match planned {
        Ok(()) => Ok(Ok(())),
        Err(DieselError::DatabaseError(_, information)) => Ok(Err(sqlstate(information.as_ref()))),
        Err(error) => Err(error),
    }
}

/// What PostgreSQL answers for a residual, with its message for each
/// SQLSTATE raised.
struct Answered {
    answer: Answer,
    messages: BTreeMap<String, String>,
}

/// A refusal PostgreSQL reported.
struct Raise {
    sqlstate: String,
    message: String,
}

/// Runs `query` behind a savepoint, rolled back to when PostgreSQL refuses
/// it, which answers the refusal.
fn guarded<T>(
    session: &mut PgConnection,
    query: impl FnOnce(&mut PgConnection) -> Result<T, DieselError>,
) -> Result<Result<T, Raise>, DieselError> {
    session.batch_execute("SAVEPOINT rlsish_guard")?;
    match query(session) {
        Ok(answer) => {
            session.batch_execute("RELEASE SAVEPOINT rlsish_guard")?;
            Ok(Ok(answer))
        }
        Err(DieselError::DatabaseError(_, information)) => {
            session.batch_execute("ROLLBACK TO SAVEPOINT rlsish_guard")?;
            Ok(Err(Raise {
                sqlstate: sqlstate(information.as_ref()),
                message: information.message().to_owned(),
            }))
        }
        Err(error) => Err(error),
    }
}

/// What PostgreSQL answers for `residual` in `session`, which acts as the
/// request, the existing and the resulting row's literals bound as `rows`,
/// with PostgreSQL's message for each SQLSTATE raised, absent when a gate
/// needs a row version not supplied.
fn postgres_answer(
    session: &mut PgConnection,
    residual: &Residual,
    rows: [Option<&str>; 2],
) -> Result<Option<Answered>, DieselError> {
    let mut messages = BTreeMap::new();
    let mut noted = |raise: Raise| {
        messages
            .entry(raise.sqlstate.clone())
            .or_insert(raise.message);
        raise.sqlstate
    };
    let (planning, gates): (Option<&str>, &[ResidualGate]) = match residual {
        Residual::Exempt | Residual::Raised(_) => {
            return Ok(Some(Answered {
                answer: residual.answer(Ok(()), &[]),
                messages,
            }));
        }
        Residual::Planned(planning) => (Some(planning), &[]),
        Residual::Gates { planning, gates } => (planning.as_deref(), gates),
        Residual::Written(write) => {
            let [existing, Some(resulting)] = rows else {
                return Ok(None);
            };
            // The write is SQL rlsish renders from the schema at runtime.
            let query = diesel::sql_query(&write.statement).bind::<Text, _>(resulting);
            let written = match (write.existing, existing) {
                (false, _) => guarded(session, |session| query.execute(session))?,
                (true, Some(existing)) => guarded(session, |session| {
                    query.bind::<Text, _>(existing).execute(session)
                })?,
                (true, None) => return Ok(None),
            };
            return Ok(Some(Answered {
                answer: WriteResidual::answer(written.map_err(&mut noted)),
                messages,
            }));
        }
    };
    let mut bound = Vec::with_capacity(gates.len());
    for gate in gates {
        let Some(row) = rows[usize::from(gate.resulting)] else {
            return Ok(None);
        };
        bound.push(row);
    }
    let planned = match planning {
        None => Ok(()),
        Some(planning) => {
            guarded(session, |session| session.batch_execute(planning))?.map_err(&mut noted)
        }
    };
    let mut clauses = Vec::with_capacity(gates.len());
    if planned.is_ok() {
        for (gate, row) in gates.iter().zip(bound) {
            let mut answers = Vec::with_capacity(gate.clauses.len());
            for clause in &gate.clauses {
                // The clause is SQL rlsish renders from the schema at runtime.
                let query = format!("SELECT ({clause}) AS passes");
                let answer = guarded(session, |session| {
                    diesel::sql_query(&query)
                        .bind::<Text, _>(row)
                        .get_result::<Pass>(session)
                })?;
                answers.push(answer.map(|pass| pass.passes).map_err(&mut noted));
            }
            clauses.push(answers);
        }
    }
    Ok(Some(Answered {
        answer: residual.answer(planned, &clauses),
        messages,
    }))
}

/// The SQLSTATE of a PostgreSQL error, `XX000` where it names none.
fn sqlstate(information: &dyn DatabaseErrorInformation) -> String {
    information
        .sqlstate()
        .map_or_else(|| "XX000".to_owned(), |state| state.as_str().to_owned())
}
