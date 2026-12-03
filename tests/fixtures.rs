//! Every rls-parity fixture judged by rlsish, against PostgreSQL 18 on the same rows.
#![expect(
    missing_docs,
    reason = "diesel's schema macros generate undocumented items"
)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use diesel::{
    connection::SimpleConnection,
    pg::PgConnection,
    prelude::*,
    result::Error as DieselError,
    sql_types::{Bool, Jsonb, Text},
};
use rlsish::{Answer, Image, Request, Residual, ResidualGate, Statement, judge, residual};
use serde_json::Value;
use sql_traits::{
    parity::{Answer as Oracle, Caller, Case, Fixture, Shape, Table, Write, fixtures, identifier},
    prelude::*,
};
use sqlparser::{
    ast::Statement as SqlStatement, dialect::PostgreSqlDialect, parser::Parser as SqlParser,
};

diesel::table! {
    pg_roles (rolname) {
        rolname -> Text,
    }
}

#[diesel::declare_sql_function]
extern "SQL" {
    fn set_config(name: Text, value: Text, local: Bool) -> Text;
}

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

/// A fresh database holding one case's roles, schema and seed, dropped with its roles.
struct Database {
    admin: PgConnection,
    connection: PgConnection,
    name: String,
    roles: Vec<String>,
}

impl Database {
    fn create(url: &str, case: &Case) -> Self {
        let mut admin = PgConnection::establish(url).expect("connecting to the cluster");
        let roles: Vec<String> = SqlParser::parse_sql(&PostgreSqlDialect {}, &case.schema)
            .expect("the case schema parses")
            .into_iter()
            .filter_map(|statement| match statement {
                SqlStatement::CreateRole(role) => Some(role.names),
                _ => None,
            })
            .flatten()
            .map(|name| name.to_string().trim_matches('"').to_owned())
            .collect();
        let occupied = pg_roles::table
            .filter(pg_roles::rolname.eq_any(&roles))
            .count()
            .get_result::<i64>(&mut admin)
            .expect("counting roles");
        assert_eq!(
            occupied, 0,
            "{} needs roles the cluster already holds",
            case.name
        );
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let name = format!("rlsish_{}_{nonce}", std::process::id());
        admin
            .batch_execute(&format!("CREATE DATABASE {}", identifier(&name)))
            .expect("creating the case database");
        let (cluster, _) = url.rsplit_once('/').expect("the URL names a database");
        let connection =
            PgConnection::establish(&format!("{cluster}/{name}")).expect("connecting to the case");
        let mut database = Self {
            admin,
            connection,
            name,
            roles,
        };
        database
            .connection
            .batch_execute(
                "SET statement_timeout = '30s'; SET TIME ZONE 'UTC'; SET DateStyle = 'ISO, MDY'",
            )
            .expect("configuring the session");
        database
            .connection
            .batch_execute(&case.schema)
            .expect("applying the schema");
        database
            .connection
            .batch_execute(&case.seed)
            .expect("applying the seed");
        database
    }

    /// Every row of `table` as the owner reads it.
    fn rows(&mut self, table: &str) -> Vec<Value> {
        // The case names the table at runtime, so no `table!` schema exists for it.
        diesel::sql_query(format!(
            "SELECT to_jsonb(t) AS row FROM {} t",
            identifier(table)
        ))
        .load::<JsonbRow>(&mut self.connection)
        .expect("reading seeded rows")
        .into_iter()
        .map(|row| row.row)
        .collect()
    }

    /// The row the owner's `statement` returns, rolled back.
    fn resulting(&mut self, statement: &str) -> Option<Value> {
        self.connection.batch_execute("BEGIN").expect("BEGIN");
        // The case's write is runtime fixture data.
        let rows = diesel::sql_query(statement).load::<JsonbRow>(&mut self.connection);
        self.connection.batch_execute("ROLLBACK").expect("ROLLBACK");
        rows.ok()?.into_iter().next().map(|row| row.row)
    }

    /// `row` of `table` as each column's text output spells it.
    fn image(&mut self, table: &str, columns: &[String], row: &Value) -> Image {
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
             FROM jsonb_populate_record(CAST(NULL AS {}), $1) r",
            identifier(table)
        ))
        .bind::<Jsonb, _>(row)
        .get_result::<JsonbRow>(&mut self.connection)
        .expect("spelling the row as text");
        let Value::Object(values) = text.row else {
            panic!("jsonb_build_object returned no object")
        };
        values
            .into_iter()
            .map(|(column, value)| (column, value.as_str().map(str::to_owned)))
            .collect()
    }

    /// What PostgreSQL answers for `residual` when `caller` acts.
    fn answer(
        &mut self,
        residual: &Residual,
        caller: &Caller,
        existing: Option<&str>,
        resulting: Option<&str>,
    ) -> Answer {
        let Residual::Gates(gates) = residual else {
            return residual.answer(&[]);
        };
        self.connection.batch_execute("BEGIN").expect("BEGIN");
        let passes = (|| {
            self.connection
                .batch_execute(&format!("SET LOCAL ROLE {}", identifier(&caller.role)))?;
            for (name, value) in &caller.settings {
                diesel::select(set_config(name, value, true))
                    .get_result::<String>(&mut self.connection)?;
            }
            let mut passes = Vec::new();
            for gate in gates {
                let row = if gate.resulting { resulting } else { existing };
                // The gate is SQL rlsish renders from the schema at runtime.
                let pass = diesel::sql_query(format!("SELECT ({}) AS passes", gate.sql))
                    .bind::<Text, _>(row.expect("the gate's row version"))
                    .get_result::<Pass>(&mut self.connection)?;
                passes.push(pass.passes);
            }
            Ok::<_, DieselError>(passes)
        })();
        self.connection.batch_execute("ROLLBACK").expect("ROLLBACK");
        match passes {
            Ok(passes) => residual.answer(&passes),
            Err(DieselError::DatabaseError(_, information)) => Answer::Raised(
                information
                    .sqlstate()
                    .map_or_else(|| "XX000".to_owned(), |state| state.as_str().to_owned()),
            ),
            Err(error) => panic!("running a gate failed: {error}"),
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let database = format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            identifier(&self.name)
        );
        if let Err(error) = self.admin.batch_execute(&database) {
            eprintln!("dropping {} failed: {error}", self.name);
        }
        for role in &self.roles {
            let statement = format!("DROP ROLE IF EXISTS {}", identifier(role));
            if let Err(error) = self.admin.batch_execute(&statement) {
                eprintln!("dropping role {role} failed: {error}");
            }
        }
    }
}

/// One statement a caller runs on one row, and the row versions it judges.
struct Probe<'p> {
    table: &'p Table,
    caller: &'p Caller,
    shape: Shape,
    write: Option<&'p Write>,
    statement: String,
    key: String,
    existing: Option<Value>,
    resulting: Option<Value>,
}

/// Every probe the case measures, as rls-parity builds them.
fn probes<'c>(case: &'c Case, database: &mut Database) -> Vec<Probe<'c>> {
    let mut probes = Vec::new();
    for table in &case.config.tables {
        let rows = database.rows(&table.name);
        let key_of = |row: &Value| {
            table
                .row_key(|column| row.get(column))
                .expect("every seeded row carries its key")
        };
        for shape in case.reads(table) {
            for caller in &case.config.callers {
                for row in &rows {
                    probes.push(Probe {
                        table,
                        caller,
                        shape,
                        write: None,
                        statement: table.statement(shape),
                        key: key_of(row),
                        existing: Some(row.clone()),
                        resulting: None,
                    });
                }
            }
        }
        for write in case.writes().filter(|write| write.table == table.name) {
            let targets: Vec<(String, Option<&Value>)> = match write.shape {
                Shape::Insert | Shape::UpdateWithoutWhere => {
                    vec![(table.write_statement(write, None), None)]
                }
                _ => rows
                    .iter()
                    .map(|row| (table.write_statement(write, Some(row)), Some(row)))
                    .collect(),
            };
            for (statement, target) in targets {
                let reached: Vec<(String, Option<Value>, Option<Value>)> = match write.shape {
                    Shape::Insert => {
                        let row: serde_json::Map<String, Value> = write
                            .row
                            .iter()
                            .map(|(column, value)| (column.clone(), value.clone()))
                            .collect();
                        let row = Value::Object(row);
                        vec![(
                            key_of(&row),
                            None,
                            database.resulting(&table.resulting_statement(write, None)),
                        )]
                    }
                    Shape::UpdateWithoutWhere => rows
                        .iter()
                        .map(|row| {
                            (
                                key_of(row),
                                Some(row.clone()),
                                database.resulting(&table.resulting_statement(write, Some(row))),
                            )
                        })
                        .collect(),
                    _ => {
                        let row = target.expect("a keyed write names its row");
                        let resulting = (write.shape == Shape::Update)
                            .then(|| {
                                database.resulting(&table.resulting_statement(write, Some(row)))
                            })
                            .flatten();
                        vec![(key_of(row), Some(row.clone()), resulting)]
                    }
                };
                for (key, existing, resulting) in reached {
                    for caller in &case.config.callers {
                        probes.push(Probe {
                            table,
                            caller,
                            shape: write.shape,
                            write: Some(write),
                            statement: statement.clone(),
                            key: key.clone(),
                            existing: existing.clone(),
                            resulting: resulting.clone(),
                        });
                    }
                }
            }
        }
    }
    probes
}

/// Whether rlsish's `answer` is the one PostgreSQL gave.
fn agrees(answer: &Answer, oracle: &Oracle) -> bool {
    match (answer, oracle) {
        (Answer::Allowed, Oracle::Visible | Oracle::Changed)
        | (Answer::Filtered, Oracle::Hidden | Oracle::Skipped) => true,
        (Answer::Raised(ours), Oracle::Error(message)) => {
            let theirs = if message.starts_with("permission denied") {
                "42501"
            } else if message.starts_with("infinite recursion") {
                "42P17"
            } else {
                return false;
            };
            ours == theirs
        }
        (Answer::Raised(ours), Oracle::Rejected(theirs)) => ours == theirs,
        _ => false,
    }
}

/// One probe's statement, caller and row, and what rlsish answered for it.
struct Outcome {
    caller: String,
    statement: String,
    row: String,
    answer: Answer,
}

/// What the run found so far.
#[derive(Default)]
struct Tally {
    failures: Vec<String>,
    refused: BTreeSet<String>,
    probed: usize,
    local: usize,
}

impl Tally {
    /// rlsish's answer for `probe`, checked against its own residual on PostgreSQL.
    fn outcome(
        &mut self,
        case: &Case,
        schema: &ParserDB,
        deployment: &Deployment,
        database: &mut Database,
        probe: &Probe<'_>,
    ) -> Option<Outcome> {
        let Some(table) = schema
            .tables()
            .find(|table| table.table_name() == probe.table.name)
        else {
            self.refused
                .insert(format!("{}: {} is no table", case.name, probe.table.name));
            return None;
        };
        let columns: Vec<String> = table
            .columns(schema)
            .expect("the table's columns")
            .map(|column| column.column_name().to_owned())
            .collect();
        let key: Vec<&str> = probe.table.key.iter().map(String::as_str).collect();
        let read: Vec<&str> = probe.table.columns.iter().map(String::as_str).collect();
        let sets: Vec<&str> = probe
            .write
            .map(|write| write.set.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let inserted: Vec<&str> = probe
            .write
            .map(|write| write.row.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let statement = match probe.shape {
            Shape::Select => Statement::Select { columns: &read },
            Shape::SelectForUpdate => Statement::SelectLocking { columns: &read },
            Shape::Insert => Statement::Insert { columns: &inserted },
            Shape::Update => Statement::Update {
                reads: &key,
                sets: &sets,
            },
            Shape::UpdateWithoutWhere => Statement::Update {
                reads: &[],
                sets: &sets,
            },
            Shape::Delete => Statement::Delete { reads: &key },
        };
        let image = |database: &mut Database, row: &Option<Value>| {
            row.as_ref()
                .map(|row| database.image(&probe.table.name, &columns, row))
        };
        let existing = image(database, &probe.existing);
        let resulting = image(database, &probe.resulting);
        let request = Request {
            role: probe.caller.role.clone(),
            settings: probe.caller.settings.clone(),
        };
        let row = format!("{}:{}", probe.table.name, probe.key);
        let label = format!(
            "{} {} {row} {}",
            case.name, probe.caller.name, probe.statement
        );
        let judged = match judge(
            schema,
            deployment,
            table,
            statement,
            &request,
            existing.as_ref(),
            resulting.as_ref(),
        ) {
            Ok(judged) => judged,
            Err(error) => {
                self.refused.insert(format!("{label}: {error}"));
                return None;
            }
        };
        let residual =
            residual(schema, table, statement, &probe.caller.role).expect("rendering the residual");
        let literal = |image: &Option<Image>| {
            image
                .as_ref()
                .map(|image| ResidualGate::row(schema, table, image).expect("the row literal"))
        };
        let postgres = database.answer(
            &residual,
            probe.caller,
            literal(&existing).as_deref(),
            literal(&resulting).as_deref(),
        );
        self.probed += 1;
        let answer = if judged == Answer::Undecided {
            postgres
        } else {
            self.local += 1;
            if judged != postgres {
                self.failures.push(format!(
                    "{label}: rlsish {judged:?}, its residual {postgres:?}"
                ));
            }
            judged
        };
        Some(Outcome {
            caller: probe.caller.name.clone(),
            statement: probe.statement.clone(),
            row,
            answer,
        })
    }

    /// Compares `outcomes` with every answer `fixture` recorded.
    fn compare(&mut self, fixture: &Fixture, outcomes: &[Outcome]) {
        let case = &fixture.case.name;
        let oracle: BTreeMap<(&str, &str, &str), &Oracle> = fixture
            .recorded
            .answer
            .iter()
            .map(|answer| {
                (
                    (
                        answer.caller.as_str(),
                        answer.row.as_str(),
                        answer.statement.as_str(),
                    ),
                    &answer.postgres,
                )
            })
            .collect();
        // A raise on any row aborts the statement on every row.
        let aborts: BTreeMap<(&str, &str), &Answer> = outcomes
            .iter()
            .filter(|outcome| matches!(outcome.answer, Answer::Raised(_)))
            .map(|outcome| {
                (
                    (outcome.caller.as_str(), outcome.statement.as_str()),
                    &outcome.answer,
                )
            })
            .collect();
        let mut answered = BTreeSet::new();
        for outcome in outcomes {
            let Outcome {
                caller,
                statement,
                row,
                answer,
            } = outcome;
            let answer = aborts
                .get(&(caller.as_str(), statement.as_str()))
                .copied()
                .unwrap_or(answer);
            let label = format!("{case} {caller} {row} {statement}");
            match oracle.get(&(caller.as_str(), row.as_str(), statement.as_str())) {
                Some(expected) if agrees(answer, expected) => {}
                Some(expected) => self.failures.push(format!(
                    "{label}: rlsish {answer:?}, PostgreSQL {expected:?}"
                )),
                None => self.failures.push(format!("{label}: no recorded answer")),
            }
            answered.insert((caller.as_str(), row.as_str(), statement.as_str()));
        }
        for &(caller, row, statement) in oracle.keys() {
            let table = row.split_once(':').map_or(row, |(table, _)| table);
            let skipped = self
                .refused
                .contains(&format!("{case}: {table} is no table"));
            if !answered.contains(&(caller, row, statement)) && !skipped {
                self.failures
                    .push(format!("{case} {caller} {row} {statement}: never judged"));
            }
        }
    }
}

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn every_fixture_agrees_with_postgres() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    let mut tally = Tally::default();
    for fixture in fixtures() {
        let fixture = fixture.expect("the embedded fixture loads");
        let case = &fixture.case;
        let schema =
            ParserDB::parse::<PostgreSqlDialect>(&case.schema).expect("the case schema parses");
        let deployment = case
            .config
            .deployment()
            .expect("the case declares its deployment");
        let mut database = Database::create(&url, case);
        let outcomes: Vec<Outcome> = probes(case, &mut database)
            .iter()
            .filter_map(|probe| tally.outcome(case, &schema, &deployment, &mut database, probe))
            .collect();
        tally.compare(&fixture, &outcomes);
    }
    println!(
        "{} probes, {} settled without PostgreSQL",
        tally.probed, tally.local
    );
    for refusal in &tally.refused {
        println!("refused {refusal}");
    }
    assert!(tally.failures.is_empty(), "{}", tally.failures.join("\n"));
}
