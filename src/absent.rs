use alloc::{collections::BTreeMap, string::ToString, vec::Vec};
use core::ops::ControlFlow;

use sql_traits::prelude::*;
use sqlparser::ast::{BinaryOperator, Expr, UnaryOperator, visit_expressions};

use crate::{
    Error, Image, Request, Statement,
    judge::{parse, truth},
    reads::{SettingRead, setting_read},
};

/// Refuses `statement` on `table` for `role` where a gate raises on every row
/// for the request holding no caller, which sets each setting declaring an
/// absent value to it.
///
/// A statement `role` may not run passes, its privilege decided as
/// [`judge`](crate::judge) decides it. A gate's leaves under `AND`, `OR` and
/// `NOT` that read such a setting are judged on their own, so a leaf raising
/// on some rows only, as it would for any caller, passes. Reads inside
/// subqueries and helper bodies are not seen.
///
/// # Errors
///
/// Returns [`Error::AbsentCallerRaises`] naming the setting and the leaf, and
/// an [`Error`] where the schema cannot answer or `role` is not declared.
pub fn absent_caller<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<(), Error> {
    let absent: BTreeMap<_, _> = deployment
        .settings()
        .iter()
        .filter_map(|setting| Some((setting.name().to_string(), setting.absent_value()?.into())))
        .collect();
    if absent.is_empty() {
        return Ok(());
    }
    let declared = database
        .role(role)
        .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
    if !statement.privileged(database, table, declared)? {
        return Ok(());
    }
    let RowSecurity::Gated(gates) =
        table.row_security(statement.row_statement(), declared, database)?
    else {
        return Ok(());
    };
    let request = Request {
        role: role.into(),
        settings: absent,
    };
    let anywhere = Image::default();
    for gate in &gates {
        for term in gate.permissive().iter().chain(gate.restrictive()) {
            for leaf in leaves(parse(&term.expression().expression().to_string())?) {
                let Some(setting) = absent_read(&leaf, &request) else {
                    continue;
                };
                let raising = truth(
                    database,
                    deployment,
                    table,
                    leaf.clone(),
                    &request,
                    &anywhere,
                )?
                .raising;
                if raising == Raising::Always {
                    return Err(Error::AbsentCallerRaises {
                        setting,
                        clause: leaf.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// The leaves of `expression` under `AND`, `OR` and `NOT`.
fn leaves(expression: Expr) -> Vec<Expr> {
    match expression {
        Expr::Nested(inner)
        | Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => leaves(*inner),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And | BinaryOperator::Or,
            right,
        } => {
            let mut found = leaves(*left);
            found.extend(leaves(*right));
            found
        }
        leaf => alloc::vec![leaf],
    }
}

/// The first setting `leaf` reads that `request` sets to its absent value.
fn absent_read(leaf: &Expr, request: &Request) -> Option<alloc::string::String> {
    let mut found = None;
    let _ = visit_expressions(leaf, |expression| {
        if let Some(SettingRead::Named(name)) = setting_read(expression)
            && let Some(name) = request
                .settings
                .keys()
                .find(|set| set.eq_ignore_ascii_case(name))
        {
            found = Some(name.clone());
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });
    found
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use sqlparser::{ast::DataType, dialect::PostgreSqlDialect};

    use super::*;

    const MARKER: &str = "connetto:absent:9a3c1f0e7b2d4c11";

    /// What `absent_caller` answers for `statement` on `docs` under `policies`,
    /// `app.user_id` a `uuid` caller whose absent value is `absent`.
    fn refusal(
        policies: &str,
        statement: Statement<'_>,
        absent: Option<&str>,
    ) -> Option<(String, String)> {
        let database = ParserDB::parse::<PostgreSqlDialect>(&alloc::format!(
            "CREATE ROLE app;
            CREATE TABLE docs (id INT PRIMARY KEY, owner UUID, label TEXT);
            GRANT SELECT, INSERT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            {policies}"
        ))
        .expect("the schema parses");
        let caller = SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Uuid))
            .expect("a caller setting")
            .may_be_unset();
        let caller = match absent {
            Some(text) => caller.with_absent_value(text),
            None => caller,
        };
        let deployment = Deployment::new("app", ["app"], vec![caller]).expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        match absent_caller(&database, &deployment, docs, statement, "app") {
            Ok(()) => None,
            Err(Error::AbsentCallerRaises { setting, clause }) => Some((setting, clause)),
            Err(error) => panic!("unexpected error: {error}"),
        }
    }

    const READ: Statement<'static> = Statement::Select { columns: &["id"] };
    const OWN: &str = "CREATE POLICY own ON docs
        USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

    #[test]
    fn a_marker_no_uuid_spells_refuses_the_cast_reading_it() {
        assert_eq!(
            refusal(OWN, READ, Some(MARKER)),
            Some((
                "app.user_id".into(),
                "owner = NULLIF(current_setting('app.user_id', true), '')::UUID".into()
            ))
        );
    }

    #[test]
    fn a_deparsed_read_of_the_absent_caller_is_refused() {
        let deparsed = "CREATE POLICY own ON docs
            USING ((owner = (NULLIF(current_setting('app.user_id'::text, true), ''::text))::uuid));";
        assert_eq!(
            refusal(deparsed, READ, Some(MARKER)),
            Some((
                "app.user_id".into(),
                "owner = (NULLIF(current_setting('app.user_id'::TEXT, true), ''::TEXT))::UUID"
                    .into()
            ))
        );
    }

    #[test]
    fn an_absent_value_the_cast_reads_passes() {
        assert_eq!(refusal(OWN, READ, Some("")), None);
        assert_eq!(
            refusal(OWN, READ, Some("00000000-0000-0000-0000-000000000000")),
            None
        );
        assert_eq!(refusal(OWN, READ, None), None);
    }

    #[test]
    fn a_leaf_raising_on_some_rows_only_passes() {
        let policy = "CREATE POLICY own ON docs
            USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid
                OR label::int = 1);";
        assert_eq!(refusal(policy, READ, Some("")), None);
        let row_dependent = "CREATE POLICY own ON docs
            USING (label::int = length(current_setting('app.user_id', true)));";
        assert_eq!(refusal(row_dependent, READ, Some(MARKER)), None);
    }

    #[test]
    fn restrictive_and_check_gates_are_refused_too() {
        let restrictive = "CREATE POLICY open ON docs USING (true);
            CREATE POLICY mine ON docs AS RESTRICTIVE
                USING (NOT owner = current_setting('app.user_id', true)::uuid);";
        assert!(refusal(restrictive, READ, Some(MARKER)).is_some());
        let check = "CREATE POLICY write ON docs FOR INSERT
            WITH CHECK (owner = current_setting('app.user_id', true)::uuid);";
        assert!(
            refusal(
                check,
                Statement::Insert {
                    columns: &["id", "owner"]
                },
                Some(MARKER)
            )
            .is_some()
        );
        assert_eq!(refusal(check, READ, Some(MARKER)), None);
    }

    #[test]
    fn a_statement_the_role_may_not_run_passes() {
        let writes = "CREATE POLICY change ON docs FOR UPDATE
                USING (owner = current_setting('app.user_id', true)::uuid);
            CREATE POLICY remove ON docs FOR DELETE
                USING (owner = current_setting('app.user_id', true)::uuid);";
        assert_eq!(
            refusal(
                writes,
                Statement::Update {
                    reads: &[],
                    sets: &[]
                },
                Some(MARKER)
            ),
            None
        );
        assert_eq!(
            refusal(writes, Statement::Delete { reads: &[] }, Some(MARKER)),
            None
        );
    }
}
