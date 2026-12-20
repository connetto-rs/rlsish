//! PostgreSQL 18 clusters leased for one test case each.

use std::sync::LazyLock;

use diesel::prelude::*;
use pg_diesel::{
    PgDieselDatabase,
    database::{PgDatabaseBuildError, PgDieselDatabaseBuilder},
    schema::pg_catalog::pg_namespace::pg_namespace,
    test_support::Pool,
};

pub static POOL: LazyLock<Pool> = LazyLock::new(|| {
    Pool::from_env(env!("CARGO_TARGET_TMPDIR")).expect("the test pool configures")
});

/// Every schema but PostgreSQL's own of the database `name` that
/// `connection` reaches, read.
pub fn catalog(connection: &mut PgConnection, name: &str) -> PgDieselDatabase {
    connection
        .build_transaction()
        .repeatable_read()
        .read_only()
        .run(|connection| {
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
                    .catalog(name)
                    .schemas(schemas),
            )
        })
        .unwrap_or_else(|error: PgDatabaseBuildError| panic!("reading {name}: {error}"))
}
