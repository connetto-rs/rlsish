//! Row policy benchmarks against PostgreSQL 18 on a cluster leased from the
//! `pg_diesel` test pool.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use diesel::{
    connection::SimpleConnection, pg::PgConnection, prelude::*, result::Error as DieselError,
};
use pg_diesel::{
    PgDieselDatabase,
    database::PgDieselDatabaseBuilder,
    test_support::{Lease, Pool, TestDatabase},
};
use rlsish::{Answer, Image, Judge, Request, Statement};
use sql_traits::prelude::*;
use sqlparser::ast::DataType;

const ROLE: &str = "rlsish_bench_app";
const ROWS: i32 = 10_000;

diesel::table! {
    /// Rows judged by each policy form.
    docs (id) {
        /// Row identifier.
        id -> Integer,
        /// Owning user.
        owner -> Nullable<Text>,
        /// Organization identifier.
        org -> Nullable<Integer>,
    }
}

struct Form {
    name: &'static str,
    policies: &'static str,
    grant: &'static str,
    insert: bool,
}

const FORMS: &[Form] = &[
    Form {
        name: "column compared with request setting",
        policies: "CREATE POLICY own ON docs USING (owner = NULLIF(current_setting('app.user_id', true), ''));",
        grant: "SELECT",
        insert: false,
    },
    Form {
        name: "column in request set",
        policies: "CREATE POLICY member ON docs USING (org = ANY(string_to_array(current_setting('app.orgs'), ',')::int[]));",
        grant: "SELECT",
        insert: false,
    },
    Form {
        name: "column compared with acting role",
        policies: "CREATE POLICY own ON docs USING (owner = current_user);",
        grant: "SELECT",
        insert: false,
    },
    Form {
        name: "permissive and restrictive policies",
        policies: "CREATE POLICY own ON docs USING (owner = current_setting('app.user_id', true));
                   CREATE POLICY shared ON docs USING (org = 1);
                   CREATE POLICY live ON docs AS RESTRICTIVE USING (org <> 0);",
        grant: "SELECT",
        insert: false,
    },
    Form {
        name: "write check refuses",
        policies: "CREATE POLICY own ON docs WITH CHECK (owner = current_setting('app.user_id', true));",
        grant: "INSERT",
        insert: true,
    },
    Form {
        name: "missing privilege",
        policies: "CREATE POLICY open ON docs USING (true);",
        grant: "SELECT (id)",
        insert: false,
    },
    Form {
        name: "policy reading own table",
        policies: "CREATE POLICY peers ON docs USING (EXISTS (SELECT 1 FROM docs mine WHERE mine.org = docs.org));",
        grant: "SELECT",
        insert: false,
    },
];

fn schema(form: &Form) -> String {
    format!(
        "CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, org INT);
         GRANT {} ON docs TO {ROLE};
         ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
         {}",
        form.grant, form.policies,
    )
}

fn owner(identifier: i32) -> String {
    if identifier % 10 == 0 {
        "alice".to_owned()
    } else if identifier % 11 == 0 {
        ROLE.to_owned()
    } else {
        format!("user{identifier}")
    }
}

fn postgres(connection: &mut PgConnection, form: &Form, identifier: i32) -> Answer {
    let result = if form.insert {
        diesel::insert_into(docs::table)
            .values((
                docs::id.eq(identifier),
                docs::owner.eq("bob"),
                docs::org.eq(identifier % 7),
            ))
            .execute(connection)
            .map(|_| Answer::Allowed)
    } else {
        diesel::select(diesel::dsl::exists(
            docs::table
                .filter(docs::id.eq(identifier))
                .select(docs::owner),
        ))
        .get_result::<bool>(connection)
        .map(|visible| {
            if visible {
                Answer::Allowed
            } else {
                Answer::Filtered
            }
        })
    };
    match result {
        Ok(answer) => answer,
        Err(DieselError::DatabaseError(_, information)) => Answer::Raised(
            information
                .sqlstate()
                .expect("a PostgreSQL error has a SQLSTATE")
                .as_str()
                .to_owned(),
        ),
        Err(error) => panic!("PostgreSQL query failed {error}"),
    }
}

/// A cluster leased from the test pool for the whole run.
fn lease() -> Lease {
    Pool::from_env(env!("CARGO_TARGET_TMPDIR"))
        .expect("the test pool configures")
        .lease()
        .expect("a cluster comes free")
}

/// A connection to `database`, holding the measured role.
fn connection(database: &TestDatabase<'_>) -> PgConnection {
    let mut connection = database.connect().expect("connecting to the database");
    connection
        .batch_execute(&format!("CREATE ROLE {ROLE}"))
        .expect("creating the role");
    connection
}

/// Declares the benchmark request.
fn request() -> (Deployment, Request) {
    let deployment = Deployment::new(
        ROLE,
        [ROLE],
        vec![
            SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                .expect("a valid setting"),
            SessionSetting::value("app.orgs", SettingValue::Caller(DataType::Text))
                .expect("a valid setting"),
        ],
    )
    .expect("a valid deployment");
    let request = Request {
        role: ROLE.into(),
        settings: BTreeMap::from([
            ("app.user_id".into(), "alice".into()),
            ("app.orgs".into(), "1,2".into()),
        ]),
    };
    (deployment, request)
}

/// The `public` schema of the database `name` that `connection` reaches.
fn catalog(connection: &mut PgConnection, name: &str) -> PgDieselDatabase {
    PgDieselDatabase::try_from(
        PgDieselDatabaseBuilder::default()
            .connection(connection)
            .catalog(name)
            .schema("public"),
    )
    .expect("the catalog reads")
}

/// Measures each form against PostgreSQL.
fn check(criterion: &mut Criterion) {
    let lease = lease();
    let bench_database = lease.create_database().expect("the database is created");
    let mut connection = connection(&bench_database);
    let (deployment, request) = request();
    for form in FORMS {
        connection
            .batch_execute("RESET ROLE; DROP TABLE IF EXISTS docs;")
            .expect("resetting the schema");
        let schema = schema(form);
        connection
            .batch_execute(&schema)
            .expect("applying the schema");
        if !form.insert {
            connection
                .batch_execute(&format!(
                    "INSERT INTO docs SELECT id,
                     CASE WHEN id % 10 = 0 THEN 'alice'
                          WHEN id % 11 = 0 THEN '{ROLE}' ELSE 'user' || id END,
                     id % 7 FROM generate_series(1, {ROWS}) AS id;
                     ANALYZE docs;"
                ))
                .expect("seeding the rows");
        }
        let database = catalog(&mut connection, bench_database.name());
        connection
            .batch_execute(&format!(
                "SET ROLE {ROLE}; SET app.user_id = 'alice'; SET app.orgs = '1,2';"
            ))
            .expect("setting the request");

        let table = database.tables().next().expect("the docs table");
        let statement = if form.insert {
            Statement::Insert {
                columns: &["id", "owner", "org"],
            }
        } else {
            Statement::Select {
                columns: &["id", "owner"],
            }
        };
        let judge =
            Judge::new(&database, &deployment, table, statement, ROLE).expect("the judge prepares");
        let images: Vec<Image> = (1..=ROWS)
            .map(|identifier| {
                [
                    ("id".to_owned(), Some(identifier.to_string())),
                    (
                        "owner".to_owned(),
                        Some(if form.insert {
                            "bob".to_owned()
                        } else {
                            owner(identifier)
                        }),
                    ),
                    ("org".to_owned(), Some((identifier % 7).to_string())),
                ]
                .into_iter()
                .collect()
            })
            .collect();
        let rows: Vec<_> = images.iter().map(|image| judge.image(image)).collect();
        let checking = judge.request(&request).expect("the request plans");

        for identifier in [1, 7, 10, 11, 14, 70] {
            let row = &rows[usize::try_from(identifier - 1).expect("a positive identifier")];
            let ours = if form.insert {
                checking.answer(None, Some(row))
            } else {
                checking.answer(Some(row), None)
            };
            assert_eq!(
                ours.expect("rlsish answers"),
                postgres(&mut connection, form, identifier),
                "{} row {identifier}",
                form.name,
            );
        }

        let mut group = criterion.benchmark_group(form.name);
        let mut next = 0usize;
        group.bench_function("rlsish", |bencher| {
            bencher.iter(|| {
                next = (next + 1) % rows.len();
                let row = black_box(&rows[next]);
                black_box(
                    if form.insert {
                        checking.answer(None, Some(row))
                    } else {
                        checking.answer(Some(row), None)
                    }
                    .expect("rlsish answers"),
                )
            });
        });
        let mut identifier = 0;
        group.bench_function("PostgreSQL", |bencher| {
            bencher.iter(|| {
                identifier = identifier % ROWS + 1;
                black_box(postgres(&mut connection, form, black_box(identifier)))
            });
        });
        group.finish();
    }
}

criterion_group!(benches, check);
criterion_main!(benches);
