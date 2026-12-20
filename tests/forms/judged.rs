/// What `statement` does to the `docs` row `(1, owner, org)` for `app` setting
/// `settings`, under `docs` created with row security and then `sql`.
fn judged(
    sql: &str,
    statement: rlsish::Statement<'_>,
    settings: &[(&str, &str)],
    (owner, org): (&str, i32),
) -> Result<rlsish::Answer, Box<dyn std::error::Error>> {
    use sql_traits::prelude::*;
    use sqlparser::ast::DataType;

    let pool = pg_diesel::test_support::Pool::from_env(std::env::temp_dir())?;
    let lease = pool.lease()?;
    let docs_database = lease.create_database()?;
    docs_database.apply(&format!(
        "CREATE ROLE app;
         CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, org INT);
         ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
         {sql}"
    ))?;
    let database = docs_database.read(["public"])?;
    let deployment = Deployment::new(
        "app",
        ["app"],
        vec![
            SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))?
                .may_be_unset(),
            SessionSetting::value(
                "app.orgs",
                SettingValue::Set {
                    element: DataType::Int(None),
                    packing: SetPacking::Delimited(",".into()),
                },
            )?
            .may_be_unset(),
        ],
    )?;
    let docs = database
        .tables()
        .find(|table| table.table_name() == "docs")
        .ok_or("no docs table")?;
    let row: rlsish::Image = [
        ("id".into(), Some("1".into())),
        ("owner".into(), Some(owner.into())),
        ("org".into(), Some(org.to_string())),
    ]
    .into_iter()
    .collect();
    let request = rlsish::Request {
        role: "app".into(),
        settings: settings
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()))
            .collect(),
    };
    let judge = rlsish::Judge::new(&database, &deployment, docs, statement, &request.role)?;
    let row = judge.image(&row);
    let (existing, resulting) = match statement {
        rlsish::Statement::Insert { .. } => (None, Some(&row)),
        _ => (Some(&row), None),
    };
    Ok(judge.request(&request)?.answer(existing, resulting)?)
}
