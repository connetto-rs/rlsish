//! Catalogs read from PostgreSQL 18 databases leased for one test each.

extern crate std;

use std::sync::LazyLock;

use pg_diesel::{PgDieselDatabase, test_support::Pool};

static POOL: LazyLock<Pool> =
    LazyLock::new(|| Pool::from_env(std::env::temp_dir()).expect("the test pool configures"));

/// The `public` schema of a fresh database `ddl` was applied to.
pub(crate) fn database(ddl: &str) -> PgDieselDatabase {
    database_in(ddl, &["public"])
}

/// `schemas` of a fresh database `ddl` was applied to.
pub(crate) fn database_in(ddl: &str, schemas: &[&str]) -> PgDieselDatabase {
    let lease = POOL.lease().expect("a cluster comes free");
    let database = lease.create_database().expect("the database is created");
    database.apply(ddl).expect("the DDL applies");
    database
        .read(schemas.iter().copied())
        .expect("the catalog reads")
}
