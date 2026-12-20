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

use diesel::{
    connection::SimpleConnection,
    pg::PgConnection,
    prelude::*,
    result::Error as DieselError,
    sql_types::{Bool, Text},
};
use rlsish::{
    Answer, Image, Residual, ResidualGate, Statement,
    parity::{ParityError, Probe, flips, replay, sets, sweep, swept_schema},
    residual,
};
use sql_traits::{
    parity::{Case, Engine, fixtures, identifier},
    prelude::*,
};
use sqlparser::dialect::PostgreSqlDialect;

diesel::table! {
    pg_roles (rolname) {
        rolname -> Text,
    }
}

diesel::table! {
    crm.notes (id) {
        id -> Integer,
        owner -> Text,
        title -> Text,
        shout -> Nullable<Text>,
        body -> Nullable<Text>,
    }
}

diesel::table! {
    crm.tickets (id) {
        id -> BigInt,
        owner -> Text,
        title -> Text,
        shout -> Nullable<Text>,
        body -> Nullable<Text>,
        day -> Date,
    }
}

#[diesel::declare_sql_function]
extern "SQL" {
    fn set_config(name: Text, value: Text, local: Bool) -> Text;
}

/// A gate clause's answer.
#[derive(QueryableByName)]
struct Pass {
    #[diesel(sql_type = Bool)]
    passes: bool,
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

/// `crm.notes`, generating `shout` from `title` through a helper reached
/// under the creation `search_path`, its updates checked by `check`.
fn generating(check: &str) -> String {
    format!(
        "CREATE ROLE rlsish_writer;
        CREATE SCHEMA crm;
        SET search_path = crm;
        CREATE FUNCTION loud(said TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE
            AS 'SELECT upper(said)';
        CREATE TABLE notes (
            id INT PRIMARY KEY,
            owner TEXT NOT NULL,
            title TEXT NOT NULL,
            shout TEXT GENERATED ALWAYS AS (loud(title)) STORED,
            body TEXT
        );
        GRANT USAGE ON SCHEMA crm TO rlsish_writer;
        GRANT SELECT, UPDATE ON notes TO rlsish_writer;
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY readable ON notes FOR SELECT USING (true);
        CREATE POLICY writable ON notes FOR UPDATE USING (true) WITH CHECK ({check});"
    )
}

/// `body` run in a transaction acting as `rlsish_writer` with `app.user`
/// set to `ann`, rolled back.
fn as_writer<T>(
    connection: &mut PgConnection,
    body: impl FnOnce(&mut PgConnection) -> Result<T, DieselError>,
) -> Result<T, DieselError> {
    connection.batch_execute("BEGIN; SET LOCAL ROLE rlsish_writer")?;
    let answer = diesel::select(set_config("app.user", "ann", true))
        .get_result::<String>(connection)
        .and_then(|_| body(connection));
    connection.batch_execute("ROLLBACK")?;
    answer
}

/// What PostgreSQL answers for `residual` acting as `rlsish_writer`, the
/// existing and the resulting row bound as `rows`.
fn gated(
    session: &mut PgConnection,
    residual: &Residual,
    rows: [Option<&str>; 2],
) -> Result<Answer, DieselError> {
    let Residual::Gates { planning, gates } = residual else {
        return Ok(residual.answer(Ok(()), &[]));
    };
    let answers = as_writer(session, |session| {
        if let Some(planning) = planning {
            session.batch_execute(planning)?;
        }
        gates
            .iter()
            .map(|gate| {
                let row = rows[usize::from(gate.resulting)].expect("the gate's row is bound");
                gate.clauses
                    .iter()
                    .map(|clause| {
                        // The clause is SQL rlsish renders from the schema at runtime.
                        diesel::sql_query(format!("SELECT ({clause}) AS passes"))
                            .bind::<Text, _>(row)
                            .get_result::<Pass>(session)
                            .map(|pass| Ok(pass.passes))
                    })
                    .collect::<Result<Vec<Result<bool, String>>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    Ok(residual.answer(Ok(()), &answers))
}

/// What a write PostgreSQL ran as the acting role answered.
fn outcome(written: Result<usize, DieselError>) -> Answer {
    match written {
        Ok(1) => Answer::Allowed,
        Err(DieselError::DatabaseError(_, information)) => Answer::Raised(
            information
                .sqlstate()
                .map(|state| state.as_str().to_owned())
                .expect("PostgreSQL names the SQLSTATE"),
        ),
        other => panic!("the write answered {other:?}"),
    }
}

/// `crm.tickets`, whose omitted columns take an identity, a default from a
/// helper reached under the creation `search_path`, a constant default, a
/// generated value over it and a default cast to its column's type, its
/// inserts checked by `check`.
fn defaulting(check: &str) -> String {
    format!(
        "CREATE ROLE rlsish_writer;
        CREATE SCHEMA crm;
        SET search_path = crm;
        CREATE FUNCTION loud(said TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE
            AS 'SELECT upper(said)';
        CREATE FUNCTION caller() RETURNS TEXT LANGUAGE sql STABLE
            AS 'SELECT current_setting(''app.user'')';
        CREATE TABLE tickets (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            owner TEXT NOT NULL DEFAULT caller(),
            title TEXT NOT NULL DEFAULT 'untitled',
            shout TEXT GENERATED ALWAYS AS (loud(title)) STORED,
            body TEXT,
            day DATE NOT NULL DEFAULT now()
        );
        GRANT USAGE ON SCHEMA crm TO rlsish_writer;
        GRANT SELECT, INSERT ON tickets TO rlsish_writer;
        ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
        CREATE POLICY readable ON tickets FOR SELECT USING (true);
        CREATE POLICY writable ON tickets FOR INSERT WITH CHECK ({check});"
    )
}

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn an_insert_is_gated_on_the_defaults_postgresql_fills() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    for check in [
        "owner = current_setting('app.user')",
        "shout = 'UNTITLED'",
        "day = current_date",
    ] {
        let schema = defaulting(check);
        let database = Database::create(&url, check, &schema, "");
        let parsed = ParserDB::parse(&PostgreSqlDialect {}, &schema).expect("the schema parses");
        let table = parsed.tables().next().expect("the table exists");
        // A fresh session runs under the default `search_path`.
        let mut session = session(&database.address).expect("connecting");
        for title in [None, Some("x")] {
            let columns: &[&str] = if title.is_some() {
                &["title", "body"]
            } else {
                &["body"]
            };
            let residual = residual(
                &parsed,
                table,
                Statement::Insert { columns },
                "rlsish_writer",
            )
            .expect("the residual");
            let image: Image = title
                .map(|title| ("title", title))
                .into_iter()
                .chain([("body", "kept")])
                .map(|(column, value)| (column.to_owned(), Some(value.to_owned())))
                .collect();
            let resulting =
                ResidualGate::row(&parsed, table, &image, Some(Statement::Insert { columns }))
                    .expect("the row binds");
            let answer = gated(&mut session, &residual, [None, Some(&resulting)])
                .unwrap_or_else(|error| panic!("{check} titled {title:?}: {error}"));
            let written = as_writer(&mut session, |session| match title {
                Some(title) => diesel::insert_into(tickets::table)
                    .values((tickets::title.eq(title), tickets::body.eq("kept")))
                    .execute(session),
                None => diesel::insert_into(tickets::table)
                    .values(tickets::body.eq("kept"))
                    .execute(session),
            });
            assert_eq!(answer, outcome(written), "{check} titled {title:?}");
        }
    }
}

#[test]
#[ignore = "needs RLSISH_DATABASE_URL naming a PostgreSQL 18 superuser connection"]
fn an_update_is_gated_on_the_generated_columns_postgresql_computes() {
    let url = std::env::var("RLSISH_DATABASE_URL").expect("RLSISH_DATABASE_URL");
    for check in ["shout = 'X'", "owner = current_setting('app.user')"] {
        let schema = generating(check);
        let database = Database::create(
            &url,
            check,
            &schema,
            "INSERT INTO crm.notes (id, owner, title, body) VALUES (1, 'ann', 'x', 'kept')",
        );
        let parsed = ParserDB::parse(&PostgreSqlDialect {}, &schema).expect("the schema parses");
        let table = parsed.tables().next().expect("the table exists");
        let update = Statement::Update {
            reads: &["id"],
            sets: &["title"],
        };
        let residual = residual(&parsed, table, update, "rlsish_writer").expect("the residual");
        assert!(
            matches!(residual, Residual::Gates { .. }),
            "{check}: the policies gate the update in {residual:?}"
        );
        let image = |title: &str, shout: Option<&str>| -> Image {
            [
                ("id", Some("1")),
                ("owner", Some("ann")),
                ("title", Some(title)),
                ("body", Some("kept")),
            ]
            .into_iter()
            .chain(shout.map(|shout| ("shout", Some(shout))))
            .map(|(column, value)| (column.to_owned(), value.map(str::to_owned)))
            .collect()
        };
        let existing =
            ResidualGate::row(&parsed, table, &image("x", Some("X")), None).expect("the row binds");
        // A fresh session runs under the default `search_path`.
        let mut session = session(&database.address).expect("connecting");
        for title in ["x", "y"] {
            let resulting = ResidualGate::row(&parsed, table, &image(title, None), Some(update))
                .expect("the row binds");
            let answer = gated(&mut session, &residual, [Some(&existing), Some(&resulting)])
                .unwrap_or_else(|error| panic!("{check} setting {title}: {error}"));
            let written = as_writer(&mut session, |session| {
                diesel::update(notes::table.filter(notes::id.eq(1)))
                    .set(notes::title.eq(title))
                    .execute(session)
            });
            assert_eq!(answer, outcome(written), "{check} setting {title}");
        }
    }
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
