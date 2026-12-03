//! Every rls-parity fixture replayed by rlsish against PostgreSQL 18 and judged
//! as rls-parity judges an engine.
#![expect(
    missing_docs,
    reason = "diesel's schema macros generate undocumented items"
)]

use std::time::{SystemTime, UNIX_EPOCH};

use diesel::{connection::SimpleConnection, pg::PgConnection, prelude::*};
use rlsish::parity::{Probe, flips, replay, sets};
use sql_traits::parity::{Case, Engine, fixtures, identifier};
use sqlparser::{
    ast::Statement as SqlStatement, dialect::PostgreSqlDialect, parser::Parser as SqlParser,
};

diesel::table! {
    pg_roles (rolname) {
        rolname -> Text,
    }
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

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn every_fixture_agrees_with_postgres() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    let mut failures = Vec::new();
    let (mut probes, mut settled, mut compared) = (0, 0, 0);
    for fixture in fixtures() {
        let fixture = fixture.expect("the embedded fixture loads");
        let case = &fixture.case;
        let deployment = case
            .config
            .deployment()
            .expect("the case declares its deployment");
        let mut database = Database::create(&url, case);
        let replay = replay(
            case,
            &deployment,
            fixture.recorded.answer.iter().map(Probe::from),
            &mut database.connection,
        )
        .expect("replaying the case");
        probes += replay.answers.len();
        settled += replay.settled;
        failures.extend(
            fixture
                .judge(Engine::Rlsish, replay.refusal.as_deref(), &replay.answers)
                .iter()
                .map(ToString::to_string),
        );
        failures.extend(replay.contradictions.iter().map(|contradiction| {
            format!(
                "{}: {} on {} by `{}` settled {:?}, its residual answers {:?}",
                case.name,
                contradiction.probe.caller,
                contradiction.probe.row,
                contradiction.probe.statement,
                contradiction.local,
                contradiction.residual
            )
        }));
        let flips = flips(case, &deployment, &mut database.connection)
            .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        if flips.refusal != replay.refusal {
            failures.push(format!(
                "{}: flips refuses {:?} where replay refuses {:?}",
                case.name, flips.refusal, replay.refusal
            ));
        }
        failures.extend(flips.uncovered.iter().map(|uncovered| {
            format!(
                "{}: deleting {} from {} changes what {} sees in {}, and no read concerns it",
                case.name,
                uncovered.deleted,
                uncovered.deleted_from,
                uncovered.caller,
                uncovered.table
            )
        }));
        let comparison = sets(case, &mut database.connection)
            .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        compared += comparison.compared;
        failures.extend(comparison.mismatches.iter().map(|mismatch| {
            format!(
                "{}: {} on {} row {} answers {:?} in a set and {:?} alone",
                case.name,
                mismatch.caller,
                mismatch.table,
                mismatch.row,
                mismatch.set,
                mismatch.alone
            )
        }));
    }
    println!(
        "{probes} probes, {settled} settled without PostgreSQL, {compared} set answers compared"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn flips_refuses_what_replay_refuses() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    let fixture = fixtures()
        .next()
        .expect("an embedded fixture")
        .expect("the embedded fixture loads");
    let case = &fixture.case;
    let deployment = case
        .config
        .deployment()
        .expect("the case declares its deployment");
    let mut database = Database::create(&url, case);
    let whole = flips(case, &deployment, &mut database.connection).expect("checking the case");
    assert_eq!(whole.refusal, None);

    let mut unparsable = case.clone();
    unparsable.schema = "CREATE TABLE (".into();
    let refused =
        flips(&unparsable, &deployment, &mut database.connection).expect("refusing the case");
    let replayed =
        replay(&unparsable, &deployment, [], &mut database.connection).expect("replaying the case");
    assert!(refused.refusal.is_some());
    assert_eq!(refused.refusal, replayed.refusal);
    assert_eq!(refused.uncovered, Vec::new());

    let mut stranger = case.clone();
    let mut caller = stranger.config.callers[0].clone();
    caller.role = "rlsish_undeclared".into();
    stranger.config.callers.push(caller);
    let skipped = flips(&stranger, &deployment, &mut database.connection)
        .expect("checking the case without the undeclared caller");
    assert_eq!(skipped, whole);
}
