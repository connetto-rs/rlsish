# rlsish

[![CI](https://github.com/connetto-rs/rlsish/actions/workflows/ci.yml/badge.svg)](https://github.com/connetto-rs/rlsish/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/connetto-rs/rlsish/blob/main/LICENSE)
[![Demo](https://img.shields.io/badge/demo-rlsish.luca.phd-orange.svg)](https://rlsish.luca.phd)

Rust crate answering in memory the subset of RLS access rules directly from loaded rows. Where a policy reads other rows, `rlsish` hands back the policy as SQL for PostgreSQL to answer on the same row. The name reads as "relish".

```rust
use std::collections::BTreeMap;

use rlsish::{Answer, Image, Request, Statement, judge};
use sql_traits::prelude::*;
use sqlparser::{ast::DataType, dialect::PostgreSqlDialect};

let database = ParserDB::parse::<PostgreSqlDialect>(
    "CREATE ROLE app;
     CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
     GRANT SELECT ON docs TO app;
     ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
     CREATE POLICY own ON docs USING (owner = current_setting('app.user_id'));",
)?;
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
assert_eq!(judge(&database, &deployment, docs, read, &as_user("alice"), Some(&row), None)?, Answer::Allowed);
assert_eq!(judge(&database, &deployment, docs, read, &as_user("bob"), Some(&row), None)?, Answer::Filtered);
# Ok::<(), Box<dyn std::error::Error>>(())
```

With the `serde` feature, every rule, residual, read and term `rlsish` determines from a schema stores and reloads, its expressions written as SQL text.
