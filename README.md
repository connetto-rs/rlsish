# rlsish

[![CI](https://github.com/connetto-rs/rlsish/actions/workflows/ci.yml/badge.svg)](https://github.com/connetto-rs/rlsish/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/connetto-rs/rlsish/blob/main/LICENSE)

Rust crate answering in memory the subset of RLS access rules directly from loaded rows. Where a policy reads other rows, `rlsish` hands back the policy as SQL for PostgreSQL to answer on the same row. The name reads as "relish".

```rust
use std::collections::BTreeMap;

use pg_diesel::test_support::Pool;
use rlsish::{Answer, Image, Judge, Request, Statement};
use sql_traits::prelude::*;
use sqlparser::ast::DataType;

let pool = Pool::from_env(std::env::temp_dir())?;
let lease = pool.lease()?;
let docs_database = lease.create_database()?;
docs_database.apply(
    "CREATE ROLE app;
     CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
     GRANT SELECT ON docs TO app;
     ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
     CREATE POLICY own ON docs USING (owner = current_setting('app.user_id'));",
)?;
let database = docs_database.read(["public"])?;
let deployment = Deployment::new(
    "app",
    ["app"],
    vec![SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))?],
)?;
let docs = database.tables().next().unwrap();
let row: Image = [("id".into(), Some("1".into())), ("owner".into(), Some("alice".into()))]
    .into_iter()
    .collect();
let read = Statement::Select { columns: &["id", "owner"] };
let as_user = |user: &str| Request {
    role: "app".into(),
    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
};
let judge = Judge::new(&database, &deployment, docs, read, "app")?;
let row = judge.image(&row);
assert_eq!(judge.request(&as_user("alice"))?.answer(Some(&row), None)?, Answer::Allowed);
assert_eq!(judge.request(&as_user("bob"))?.answer(Some(&row), None)?, Answer::Filtered);
# Ok::<(), Box<dyn std::error::Error>>(())
```

A prepared request's scalar-setting comparison takes about 119 ns per row, compared with 95 µs for PostgreSQL 18 over loopback on an AMD Ryzen Threadripper PRO 5975WX, about 797 times faster.

With the `serde` feature, every rule, residual, read and term `rlsish` determines from a schema stores and reloads, its expressions written as SQL text.
