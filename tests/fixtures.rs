//! Every rls-parity fixture replayed by rlsish against PostgreSQL 18 and judged
//! as rls-parity judges an engine, and every vendored corpus swept.
#![expect(
    missing_docs,
    reason = "diesel's schema macros generate undocumented items"
)]

use std::{fmt::Write as _, path::Path};

use diesel::{
    connection::SimpleConnection,
    pg::PgConnection,
    prelude::*,
    result::Error as DieselError,
    sql_types::{Bool, Text},
};
use pg_diesel::test_support::Lease;
use rlsish::{
    Answer, Image, Request, Residual, ResidualGate, Statement, WriteResidual,
    parity::{ParityError, Probe, flips, replay, sets, sweep, swept_schema},
    residual,
};
use sql_traits::{
    parity::{Case, Engine, fixtures, identifier},
    prelude::*,
};

mod common;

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

/// A fresh database on a cluster of its own holding one schema and its seed,
/// the cluster reset when it drops.
struct Database {
    connection: PgConnection,
    address: String,
    name: String,
    _lease: Lease,
}

impl Database {
    fn create(label: &str, schema: &str, seed: &str) -> Self {
        let lease = common::POOL.lease().expect("a cluster comes free");
        let created = lease.create_database().expect("the database is created");
        let (address, name) = (created.url(), created.name().to_owned());
        let mut connection = session(&address).expect("connecting to the database");
        connection
            .batch_execute(schema)
            .unwrap_or_else(|error| panic!("{label}: applying the schema: {error}"));
        if !seed.trim().is_empty() {
            connection
                .batch_execute(seed)
                .unwrap_or_else(|error| panic!("{label}: applying the seed: {error}"));
        }
        Self {
            connection,
            address,
            name,
            _lease: lease,
        }
    }

    fn of(case: &Case) -> Self {
        Self::create(&case.name, &case.schema, &case.seed)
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

#[test]
fn every_fixture_compiled_gates_agree_with_engine_and_postgres() {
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
        let mut database = Database::of(case);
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
fn an_insert_is_gated_on_the_defaults_postgresql_fills() {
    for check in [
        "owner = current_setting('app.user')",
        "shout = 'UNTITLED'",
        "day = current_date",
    ] {
        let schema = defaulting(check);
        let mut database = Database::create(check, &schema, "");
        let parsed = common::catalog(&mut database.connection, &database.name);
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
fn an_update_is_gated_on_the_generated_columns_postgresql_computes() {
    for check in ["shout = 'X'", "owner = current_setting('app.user')"] {
        let schema = generating(check);
        let mut database = Database::create(
            check,
            &schema,
            "INSERT INTO crm.notes (id, owner, title, body) VALUES (1, 'ann', 'x', 'kept')",
        );
        let parsed = common::catalog(&mut database.connection, &database.name);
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

const COPYING: &str = "CREATE ROLE rlsish_writer;
    CREATE ROLE rlsish_copier BYPASSRLS;
    CREATE SCHEMA crm;
    SET search_path = crm;
    CREATE TABLE resources (
        id INT PRIMARY KEY,
        kind TEXT NOT NULL,
        hidden BOOLEAN NOT NULL DEFAULT false,
        parent_id INT,
        parent_kind TEXT,
        archived_at TIMESTAMPTZ,
        UNIQUE (id, kind),
        FOREIGN KEY (parent_id, parent_kind) REFERENCES resources (id, kind)
    );
    CREATE FUNCTION stamp_archived_at() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
        IF NEW.archived_at IS NOT NULL THEN
            NEW.archived_at := now();
        END IF;
        RETURN NEW;
    END $$;
    CREATE FUNCTION copy_parent_kind() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
        SELECT parent.kind INTO NEW.parent_kind
            FROM crm.resources parent WHERE parent.id = NEW.parent_id;
        RETURN NEW;
    END $$;
    ALTER FUNCTION copy_parent_kind() OWNER TO rlsish_copier;
    GRANT USAGE ON SCHEMA crm TO rlsish_writer, rlsish_copier;
    GRANT SELECT ON resources TO rlsish_copier;
    GRANT SELECT, INSERT ON resources TO rlsish_writer;
    CREATE TRIGGER stamp BEFORE INSERT ON resources
        FOR EACH ROW EXECUTE FUNCTION stamp_archived_at();
    CREATE TRIGGER copy BEFORE INSERT ON resources
        FOR EACH ROW EXECUTE FUNCTION copy_parent_kind();
    ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
    ALTER TABLE resources FORCE ROW LEVEL SECURITY;
    CREATE POLICY readable ON resources FOR SELECT USING (NOT hidden);
    CREATE POLICY creatable ON resources FOR INSERT
        WITH CHECK (archived_at IS NULL AND parent_kind = 'folder');";

const STAMPING: &str = "CREATE ROLE rlsish_writer;
    CREATE SCHEMA crm;
    SET search_path = crm;
    CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL, body TEXT);
    CREATE FUNCTION stamp_owner() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN
        NEW.owner := current_setting('app.user');
        RETURN NEW;
    END $$;
    CREATE TRIGGER stamp BEFORE UPDATE OF body ON notes
        FOR EACH ROW EXECUTE FUNCTION stamp_owner();
    GRANT USAGE ON SCHEMA crm TO rlsish_writer;
    GRANT SELECT, UPDATE ON notes TO rlsish_writer;
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
    CREATE POLICY readable ON notes FOR SELECT USING (true);
    CREATE POLICY writable ON notes FOR UPDATE USING (true)
        WITH CHECK (owner = current_setting('app.user'));";

/// The SQLSTATE of `written`, which an error other than PostgreSQL's
/// refusal leaves `Err`.
fn refusal(written: Result<usize, DieselError>) -> Result<Result<usize, String>, DieselError> {
    match written {
        Ok(count) => Ok(Ok(count)),
        Err(DieselError::DatabaseError(_, information)) => Ok(Err(information
            .sqlstate()
            .map(|state| state.as_str().to_owned())
            .expect("PostgreSQL names the SQLSTATE"))),
        Err(error) => Err(error),
    }
}

/// What PostgreSQL answers for `write` acting as `rlsish_writer`, the
/// existing and the resulting row bound as `rows`.
fn written(
    session: &mut PgConnection,
    write: &WriteResidual,
    rows: [Option<&str>; 2],
) -> Result<Answer, DieselError> {
    let resulting = rows[1].expect("the resulting row is bound");
    // The write is SQL rlsish renders from the schema at runtime.
    let query = diesel::sql_query(&write.statement).bind::<Text, _>(resulting);
    let count = as_writer(session, |session| {
        if write.existing {
            query
                .bind::<Text, _>(rows[0].expect("the existing row is bound"))
                .execute(session)
        } else {
            query.execute(session)
        }
    });
    Ok(WriteResidual::answer(refusal(count)?))
}

#[test]
fn an_insert_is_gated_on_the_row_its_before_triggers_leave() {
    let mut database = Database::create(
        "copying",
        COPYING,
        "INSERT INTO crm.resources (id, kind, hidden)
            VALUES (1, 'folder', false), (2, 'folder', true), (3, 'project', false)",
    );
    let parsed = common::catalog(&mut database.connection, &database.name);
    let table = parsed.tables().next().expect("the table exists");
    let deployment =
        Deployment::new("rlsish_writer", ["rlsish_writer"], vec![]).expect("the deployment");
    let request = Request {
        role: "rlsish_writer".into(),
        settings: std::collections::BTreeMap::new(),
    };
    let columns = ["id", "kind", "parent_id", "parent_kind", "archived_at"];
    let insert = Statement::Insert { columns: &columns };
    let Residual::Written(write) =
        residual(&parsed, table, insert, "rlsish_writer").expect("the residual")
    else {
        panic!("a policy reads columns the triggers assign, so the insert answers");
    };
    let mut session = session(&database.address).expect("connecting");
    for (parent, kind, archived) in [
        (Some("1"), None, None),
        (Some("1"), Some("project"), None),
        (Some("2"), Some("folder"), None),
        (Some("3"), Some("folder"), None),
        (Some("1"), Some("folder"), Some("2020-01-01 00:00:00+00")),
        (None, Some("folder"), None),
    ] {
        let case = format!("parent {parent:?} handed {kind:?} archived {archived:?}");
        let image: Image = [
            ("id", Some("10")),
            ("kind", Some("project")),
            ("parent_id", parent),
            ("parent_kind", kind),
            ("archived_at", archived),
        ]
        .into_iter()
        .map(|(column, value)| (column.to_owned(), value.map(str::to_owned)))
        .collect();
        let local = rlsish::judge(
            &parsed,
            &deployment,
            table,
            insert,
            &request,
            None,
            Some(&image),
        )
        .expect("the judge answers");
        assert_eq!(local, Answer::Undecided, "{case}");
        let resulting =
            ResidualGate::row(&parsed, table, &image, Some(insert)).expect("the row binds");
        let answer = written(&mut session, &write, [None, Some(&resulting)])
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        let literal = |value: Option<&str>| {
            value.map_or_else(|| "NULL".to_owned(), |value| format!("'{value}'"))
        };
        let insert = format!(
            "INSERT INTO crm.resources (id, kind, parent_id, parent_kind, archived_at)
                VALUES (10, 'project', {}, {}, {})",
            literal(parent),
            literal(kind),
            literal(archived)
        );
        let actual = as_writer(&mut session, |session| {
            diesel::sql_query(&insert).execute(session)
        });
        assert_eq!(
            answer,
            WriteResidual::answer(refusal(actual).expect("the insert runs")),
            "{case}"
        );
    }
}

#[test]
fn an_update_is_gated_on_the_row_its_firing_before_triggers_leave() {
    let mut database = Database::create(
        "stamping",
        STAMPING,
        "INSERT INTO crm.notes (id, owner, title, body) VALUES (1, 'bob', 'x', 'seed')",
    );
    let parsed = common::catalog(&mut database.connection, &database.name);
    let table = parsed.tables().next().expect("the table exists");
    let image = |title: &str, body: &str| -> Image {
        [
            ("id", "1"),
            ("owner", "bob"),
            ("title", title),
            ("body", body),
        ]
        .into_iter()
        .map(|(column, value)| (column.to_owned(), Some(value.to_owned())))
        .collect()
    };
    let existing =
        ResidualGate::row(&parsed, table, &image("x", "seed"), None).expect("the row binds");
    let mut session = session(&database.address).expect("connecting");
    for set in ["body", "title"] {
        let update = Statement::Update {
            reads: &["id"],
            sets: &[set],
        };
        let handed = if set == "body" {
            image("x", "y")
        } else {
            image("y", "seed")
        };
        let resulting =
            ResidualGate::row(&parsed, table, &handed, Some(update)).expect("the row binds");
        let rows = [Some(existing.as_str()), Some(resulting.as_str())];
        let answer = match residual(&parsed, table, update, "rlsish_writer").expect("the residual")
        {
            Residual::Written(write) => {
                assert_eq!(set, "body", "only the update of body fires the trigger");
                written(&mut session, &write, rows)
            }
            gates => {
                assert_eq!(set, "title", "the update of body fires the trigger");
                gated(&mut session, &gates, rows)
            }
        }
        .unwrap_or_else(|error| panic!("setting {set}: {error}"));
        let actual = as_writer(&mut session, |session| {
            diesel::sql_query(format!("UPDATE crm.notes SET {set} = 'y' WHERE id = 1"))
                .execute(session)
        });
        assert_eq!(
            answer,
            WriteResidual::answer(refusal(actual).expect("the update runs")),
            "setting {set}"
        );
    }
    let unread = Statement::Update {
        reads: &[],
        sets: &["body"],
    };
    assert!(
        matches!(
            residual(&parsed, table, unread, "rlsish_writer"),
            Err(rlsish::Error::UnlocatedUpdate(_))
        ),
        "an update reading no column cannot name its row without SELECT policies"
    );
}

#[test]
fn flips_refuses_what_replay_refuses() {
    let fixture = fixtures()
        .next()
        .expect("an embedded fixture")
        .expect("the embedded fixture loads");
    let case = &fixture.case;
    let deployment = case
        .config
        .deployment()
        .expect("the case declares its deployment");
    let mut database = Database::of(case);
    let whole = flips(case, &deployment, &mut database.connection).expect("checking the case");
    assert_eq!(whole.refusal, None);

    let mut viewed = case.clone();
    database
        .connection
        .batch_execute(&format!(
            "CREATE VIEW rlsish_view AS SELECT * FROM {}",
            identifier(&case.config.tables[0].name)
        ))
        .expect("creating the view");
    viewed.config.tables[0].name = "rlsish_view".into();
    let refused = flips(&viewed, &deployment, &mut database.connection).expect("refusing the case");
    let replayed =
        replay(&viewed, &deployment, [], &mut database.connection).expect("replaying the case");
    assert!(refused.refusal.is_some());
    assert_eq!(refused.refusal, replayed.refusal);

    let mut stranger = case.clone();
    let mut caller = stranger.config.callers[0].clone();
    caller.role = "rlsish_undeclared".into();
    stranger.config.callers.push(caller);
    let skipped = flips(&stranger, &deployment, &mut database.connection)
        .expect("checking the case without the undeclared caller");
    assert_eq!(skipped, whole);
}

#[test]
fn every_corpus_compiled_gates_agree_with_engine_and_postgres() {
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
        let swept = swept_schema(&schema);
        let mut database = Database::create(&label, &swept, &seed);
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
