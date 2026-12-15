//! Every rls-parity fixture replayed by rlsish against PostgreSQL 18 and judged
//! as rls-parity judges an engine, and every vendored corpus swept.
#![expect(
    missing_docs,
    reason = "diesel's schema macros generate undocumented items"
)]

use std::{
    fmt::Write as _,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use diesel::{connection::SimpleConnection, pg::PgConnection, prelude::*};
use rlsish::parity::{ParityError, Probe, flips, replay, sets, sweep, swept_schema};
use sql_traits::parity::{Case, Engine, fixtures, identifier};

diesel::table! {
    pg_roles (rolname) {
        rolname -> Text,
    }
}

/// Held by the one database alive at a time, since roles are global to the
/// cluster and every test creates its schema's roles there.
static CLUSTER: Mutex<()> = Mutex::new(());

/// A fresh database holding one schema and its seed, dropped with the roles
/// loading them created.
struct Database {
    admin: PgConnection,
    connection: PgConnection,
    address: String,
    name: String,
    roles: Vec<String>,
    _cluster: MutexGuard<'static, ()>,
}

impl Database {
    fn create(url: &str, label: &str, schema: &str, seed: &str) -> Self {
        let alone = CLUSTER.lock().unwrap_or_else(PoisonError::into_inner);
        let mut admin = PgConnection::establish(url).expect("connecting to the cluster");
        let held = pg_roles::table
            .select(pg_roles::rolname)
            .load::<String>(&mut admin)
            .expect("listing roles");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let name = format!("rlsish_{}_{nonce}", std::process::id());
        admin
            .batch_execute(&format!("CREATE DATABASE {}", identifier(&name)))
            .expect("creating the database");
        let (cluster, _) = url.rsplit_once('/').expect("the URL names a database");
        let address = format!("{cluster}/{name}");
        let connection = session(&address).expect("connecting to the database");
        let mut database = Self {
            admin,
            connection,
            address,
            name,
            roles: Vec::new(),
            _cluster: alone,
        };
        let loaded = database.connection.batch_execute(schema);
        database.roles = pg_roles::table
            .select(pg_roles::rolname)
            .filter(pg_roles::rolname.ne_all(&held))
            .load(&mut database.admin)
            .expect("listing the created roles");
        loaded.unwrap_or_else(|error| panic!("{label}: applying the schema: {error}"));
        if !seed.trim().is_empty() {
            database
                .connection
                .batch_execute(seed)
                .unwrap_or_else(|error| panic!("{label}: applying the seed: {error}"));
        }
        database
    }

    fn of(url: &str, case: &Case) -> Self {
        Self::create(url, &case.name, &case.schema, &case.seed)
    }
}

/// A connection to the database at `address`, configured as every session
/// the tests read through.
fn session(address: &str) -> Result<PgConnection, ParityError> {
    let mut connection = PgConnection::establish(address)?;
    connection.batch_execute(
        "SET statement_timeout = '30s'; SET TIME ZONE 'UTC'; SET DateStyle = 'ISO, MDY'",
    )?;
    Ok(connection)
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
fn every_fixture_compiled_gates_agree_with_engine_and_postgres() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    let mut failures = Vec::new();
    let (mut probes, mut settled, mut compared) = (0, 0, 0);
    let (mut compiled, mut fallback) = (0, 0);
    for fixture in fixtures() {
        let fixture = fixture.expect("the embedded fixture loads");
        let case = &fixture.case;
        let deployment = case
            .config
            .deployment()
            .expect("the case declares its deployment");
        let mut database = Database::of(&url, case);
        let replay = replay(
            case,
            &deployment,
            fixture.recorded.answer.iter().map(Probe::from),
            &mut database.connection,
        )
        .unwrap_or_else(|error| panic!("{} {error}", case.name));
        probes += replay.answers.len();
        settled += replay.settled;
        compiled += replay.compiled;
        fallback += replay.fallback;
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
        "{probes} probes, {settled} settled without PostgreSQL, {compared} set answers compared, {compiled} compiled gate evaluations checked, {fallback} fallback gate evaluations"
    );
    assert!(compiled > 0, "fixtures checked no compiled gates");
    assert!(fallback > 0, "fixtures exercised no fallback gates");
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
    let mut database = Database::of(&url, case);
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

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn every_corpus_compiled_gates_agree_with_engine_and_postgres() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    let corpora = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpora");
    let chosen = std::env::var("RLSISH_CORPUS").unwrap_or_default();
    let mut directories: Vec<_> = std::fs::read_dir(&corpora)
        .expect("listing the corpora")
        .map(|entry| entry.expect("a corpus entry").path())
        .filter(|path| path.join("schema.sql").is_file())
        .filter(|path| path.to_string_lossy().contains(chosen.as_str()))
        .collect();
    directories.sort();
    assert!(
        !directories.is_empty(),
        "no corpus under {}",
        corpora.display()
    );
    let mut failures = Vec::new();
    let mut report = String::new();
    let (mut compiled, mut fallback) = (0, 0);
    for directory in directories {
        let label = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a corpus name")
            .to_owned();
        let schema = std::fs::read_to_string(directory.join("schema.sql")).expect("the schema");
        let seed = std::fs::read_to_string(directory.join("seed.sql")).unwrap_or_default();
        let swept = match swept_schema(&schema) {
            Ok(swept) => swept,
            Err(error) => {
                failures.push(format!("{label}: refused, {error}"));
                continue;
            }
        };
        let mut database = Database::create(&url, &label, &swept, &seed);
        let address = database.address.clone();
        let found = sweep(&swept, &mut database.connection, || session(&address))
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        compiled += found.compiled;
        fallback += found.fallback;
        let _ = writeln!(
            report,
            "{label} compiled gate evaluations checked {}, fallback gate evaluations {}",
            found.compiled, found.fallback
        );
        let _ = writeln!(
            report,
            "{label}: {} rows inserted, {} tables empty, {} requests, {} answers compared, {} settled, {} wrong",
            found.inserted,
            found.empty.len(),
            found.requests,
            found.compared,
            found.settled,
            found.wrong.len()
        );
        for (table, count) in &found.undecided {
            let _ = writeln!(report, "  {table}: {count} undecided");
            for (part, count) in found.unsettled.get(table).into_iter().flatten() {
                let _ = writeln!(report, "    {count} {part}");
            }
        }
        for (table, reason) in &found.unjudged {
            let _ = writeln!(report, "  {table}: unjudged, {reason}");
        }
        for (table, reason) in &found.empty {
            let _ = writeln!(report, "  {table}: empty, {reason}");
        }
        failures.extend(found.wrong.iter().map(|wrong| {
            format!(
                "{label}: {} as {} with {:?} reading {} row {}: PostgreSQL {:?}, rlsish {:?} ({:?})",
                wrong.table,
                wrong.request.role,
                wrong.request.settings,
                wrong.table,
                wrong.row,
                wrong.postgres,
                wrong.rlsish,
                wrong.answerer
            )
        }));
    }
    println!("{report}");
    println!("{compiled} compiled gate evaluations checked, {fallback} fallback gate evaluations");
    assert!(compiled + fallback > 0, "corpora exercised no gates");
    if chosen.is_empty() {
        assert!(compiled > 0, "corpora checked no compiled gates");
        assert!(fallback > 0, "corpora exercised no fallback gates");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
