use alloc::{boxed::Box, string::String, vec::Vec};
use core::ops::ControlFlow;

use sql_traits::{prelude::*, utils::walk::walk_expressions};
use sqlparser::ast::{BinaryOperator, Expr, UnaryOperator, Value};

use crate::{
    Error, Image, Request, Statement,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE, parse, predicate, truth},
    reads::conjuncts,
};

/// What a table's row policies let a read see, as one condition over the
/// table's own columns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Rule {
    /// No policy applies, so the read sees every row.
    Exempt,
    /// PostgreSQL refuses the read with this SQLSTATE.
    Raised(String),
    /// The read sees the rows on which this condition is true.
    #[cfg_attr(feature = "serde", serde(with = "crate::persisted::boxed"))]
    Condition(Box<Expr>),
}

/// The rule the row policies of `table` apply when `role` reads `columns`,
/// each gate composed as PostgreSQL composes it and the gates joined under
/// `AND`.
///
/// # Errors
///
/// Returns an [`Error`] when the role is not declared, the schema cannot
/// answer, or a composed gate does not parse back.
pub fn read_rule<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    columns: &[&str],
    role: &str,
) -> Result<Rule, Error> {
    let role = database
        .role(role)
        .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
    let statement = Statement::Select { columns };
    if !statement.privileged(database, table, role)? {
        return Ok(Rule::Raised(INSUFFICIENT_PRIVILEGE.into()));
    }
    let gates = match table.row_security(statement.row_statement(), role, database)? {
        RowSecurity::Exempt(_) => return Ok(Rule::Exempt),
        RowSecurity::InfiniteRecursion { .. } => {
            return Ok(Rule::Raised(INFINITE_RECURSION.into()));
        }
        RowSecurity::Gated(gates) => gates,
    };
    let composed: Vec<String> = gates.iter().map(predicate).collect();
    Ok(Rule::Condition(Box::new(parse(&composed.join(" AND "))?)))
}

impl Rule {
    /// The rule with each clause that reads no column and whose value
    /// `request` alone settles replaced by that value, every other clause
    /// left as written, and `AND`, `OR` and `NOT` over a settled value
    /// reduced as PostgreSQL reduces them, `NULL` included.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the schema cannot answer.
    pub fn settled<DB: DatabaseLike>(
        &self,
        database: &DB,
        deployment: &Deployment,
        table: &DB::Table,
        request: &Request,
    ) -> Result<Self, Error> {
        let Self::Condition(condition) = self else {
            return Ok(self.clone());
        };
        let unknown = Image::default();
        let settled = settle(condition, &mut |clause| {
            let truth = truth(
                database,
                deployment,
                table,
                clause.clone(),
                request,
                &unknown,
            )?;
            Ok(match (truth.raising, truth.outcomes) {
                (Raising::Never, Outcomes::TRUE) => Some(true),
                (Raising::Never, Outcomes::FALSE) => Some(false),
                _ => None,
            })
        })?;
        Ok(Self::Condition(Box::new(settled)))
    }

    /// Each condition every row the rule admits must meet that compares a
    /// column of `table` with a setting `deployment` declares, such as the
    /// caller or a set of subjects, read as `role` reads it. A comparison
    /// inside an `OR` binds no row and is left out.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the role is not declared, a condition reads
    /// a setting in a way `deployment` does not admit, or the schema cannot
    /// answer.
    pub fn comparisons<'db, DB: DatabaseLike>(
        &self,
        database: &'db DB,
        deployment: &'db Deployment,
        table: &'db DB::Table,
        role: &str,
    ) -> Result<Vec<SettingComparison<'db, DB>>, Error> {
        let Self::Condition(condition) = self else {
            return Ok(Vec::new());
        };
        let role = database
            .role(role)
            .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
        let mut written = Vec::new();
        conjuncts(condition, &mut written);
        let mut compared = Vec::new();
        for conjunct in written {
            if let Some(comparison) =
                table.setting_comparison(database, deployment, role, conjunct)?
            {
                compared.push(comparison);
            }
        }
        Ok(compared)
    }
}

/// `clause` with each largest part that reads no column and `decide`
/// settles replaced by its value, read through `AND`, `OR`, `NOT` and
/// parentheses, each operator over a settled value reduced.
fn settle(
    clause: &Expr,
    decide: &mut impl FnMut(&Expr) -> Result<Option<bool>, Error>,
) -> Result<Expr, Error> {
    if !reads_column(clause)
        && let Some(value) = decide(clause)?
    {
        return Ok(boolean(value));
    }
    Ok(match clause {
        Expr::BinaryOp {
            left,
            op: op @ (BinaryOperator::And | BinaryOperator::Or),
            right,
        } => {
            let (left, right) = (settle(left, decide)?, settle(right, decide)?);
            // `x AND false` and `x OR true` hold whatever `x` is, `NULL` included.
            let absorbing = *op == BinaryOperator::Or;
            match (literal(&left), literal(&right)) {
                (Some(value), _) | (_, Some(value)) if value == absorbing => boolean(absorbing),
                (Some(_), _) => right,
                (_, Some(_)) => left,
                (None, None) => Expr::BinaryOp {
                    left: Box::new(left),
                    op: op.clone(),
                    right: Box::new(right),
                },
            }
        }
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr,
        } => {
            let inner = settle(expr, decide)?;
            match literal(&inner) {
                Some(value) => boolean(!value),
                None => Expr::UnaryOp {
                    op: UnaryOperator::Not,
                    expr: Box::new(inner),
                },
            }
        }
        Expr::Nested(inner) => {
            let inner = settle(inner, decide)?;
            match literal(&inner) {
                Some(value) => boolean(value),
                None => Expr::Nested(Box::new(inner)),
            }
        }
        other => other.clone(),
    })
}

/// Whether `clause` names a column anywhere.
fn reads_column(clause: &Expr) -> bool {
    walk_expressions(clause, |expression| match expression {
        Expr::Identifier(_) | Expr::CompoundIdentifier(_) => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// The boolean literal `value`.
fn boolean(value: bool) -> Expr {
    Expr::Value(Value::Boolean(value).into())
}

/// The value of `clause` when it is a boolean literal.
fn literal(clause: &Expr) -> Option<bool> {
    match clause {
        Expr::Value(value) => match value.value {
            Value::Boolean(value) => Some(value),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, format, vec};

    use sqlparser::{ast::DataType, dialect::PostgreSqlDialect};

    use super::*;

    const SCHEMA: &str = "
        CREATE ROLE app;
        CREATE ROLE outsider;
        CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
        CREATE TABLE notes (id INT PRIMARY KEY);
        GRANT SELECT ON docs, notes TO app;
        ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY staff ON docs
            USING (current_setting('app.kind', true) = 'staff' OR owner = current_setting('app.user_id', true));
        CREATE POLICY open ON docs AS RESTRICTIVE USING (id > 0);
    ";

    fn database() -> ParserDB {
        ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("the schema parses")
    }

    fn deployment() -> Deployment {
        Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                    .expect("a caller setting"),
                SessionSetting::value("app.kind", SettingValue::Scalar(DataType::Text))
                    .expect("a scalar setting"),
            ],
        )
        .expect("a deployment")
    }

    fn table<'d>(database: &'d ParserDB, name: &str) -> &'d <ParserDB as DatabaseLike>::Table {
        database
            .tables()
            .find(|table| table.table_name() == name)
            .expect("the table exists")
    }

    fn kind(kind: &str) -> Request {
        Request {
            role: "app".into(),
            settings: BTreeMap::from([
                ("app.user_id".into(), "bob".into()),
                ("app.kind".into(), kind.into()),
            ]),
        }
    }

    fn condition(sql: &str) -> Rule {
        Rule::Condition(Box::new(parse(sql).expect("the condition parses")))
    }

    #[test]
    fn a_read_rule_composes_permissive_and_restrictive_policies() {
        let database = database();
        let rule = read_rule(&database, table(&database, "docs"), &["id"], "app").expect("a rule");
        assert_eq!(
            rule,
            condition(
                "((current_setting('app.kind', true) = 'staff' OR owner = current_setting('app.user_id', true))) AND (id > 0)"
            )
        );
    }

    #[test]
    fn a_read_rule_without_policies_or_privilege_says_so() {
        let database = database();
        let notes = table(&database, "notes");
        assert_eq!(
            read_rule(&database, notes, &["id"], "app").expect("a rule"),
            Rule::Exempt
        );
        assert_eq!(
            read_rule(&database, notes, &["id"], "outsider").expect("a rule"),
            Rule::Raised(INSUFFICIENT_PRIVILEGE.into())
        );
    }

    #[test]
    fn a_settled_rule_replaces_only_the_clauses_the_request_decides() {
        let database = database();
        let docs = table(&database, "docs");
        let rule = read_rule(&database, docs, &["id"], "app").expect("a rule");
        let settled = |request: &Request| {
            rule.settled(&database, &deployment(), docs, request)
                .expect("the rule settles")
        };
        assert_eq!(settled(&kind("staff")), condition("(id > 0)"));
        assert_eq!(
            settled(&kind("guest")),
            condition("((owner = current_setting('app.user_id', true))) AND (id > 0)")
        );
    }

    #[test]
    fn a_rule_names_the_columns_it_requires_to_match_the_request() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, team TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs USING (owner = current_setting('app.user_id', true));
            CREATE POLICY teams ON docs AS RESTRICTIVE
                USING (team = ANY(string_to_array(current_setting('app.subjects', true), ',')));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                    .expect("a caller setting"),
                SessionSetting::value(
                    "app.subjects",
                    SettingValue::Set {
                        element: DataType::Text,
                        packing: SetPacking::Delimited(",".into()),
                    },
                )
                .expect("a set setting"),
            ],
        )
        .expect("a deployment");
        let docs = table(&database, "docs");
        let rule = read_rule(&database, docs, &["id"], "app").expect("a rule");
        let compared: Vec<(String, bool)> = rule
            .comparisons(&database, &deployment, docs, "app")
            .expect("the rule is read")
            .iter()
            .map(|comparison| match comparison.operands() {
                ComparisonOperands::Caller { column, .. } => (column.column_name().into(), true),
                ComparisonOperands::Set { column, .. } => (column.column_name().into(), false),
                other => panic!("unexpected comparison {other:?}"),
            })
            .collect();
        assert_eq!(compared, [("owner".into(), true), ("team".into(), false)]);
        let request = |subjects: &str| Request {
            role: "app".into(),
            settings: BTreeMap::from([
                ("app.user_id".into(), "bob".into()),
                ("app.subjects".into(), subjects.into()),
            ]),
        };
        for subjects in ["", "red,blue"] {
            assert_eq!(
                rule.settled(&database, &deployment, docs, &request(subjects))
                    .expect("the rule settles"),
                rule,
                "{subjects:?}"
            );
        }
    }

    #[test]
    fn a_comparison_one_policy_of_several_writes_is_not_required() {
        let database = database();
        let docs = table(&database, "docs");
        let rule = read_rule(&database, docs, &["id"], "app").expect("a rule");
        assert!(
            rule.comparisons(&database, &deployment(), docs, "app")
                .expect("the rule is read")
                .is_empty()
        );
        assert!(
            Rule::Exempt
                .comparisons(&database, &deployment(), docs, "app")
                .expect("the rule is read")
                .is_empty()
        );
    }

    #[test]
    fn a_stated_capability_list_settles_the_cap() {
        for cap in [
            "'docs:read' = ANY(string_to_array(current_setting('app.bot_list', true), ','))",
            "('docs:read'::text = ANY (string_to_array(current_setting('app.bot_list'::text, true), ','::text)))",
        ] {
            a_stated_capability_list_settles(cap);
        }
    }

    /// Asserts a request's capability list settles the restrictive `cap` on
    /// an owner policy.
    fn a_stated_capability_list_settles(cap: &str) {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            &format!(
                "CREATE ROLE app;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs USING (owner = current_setting('app.user_id', true));
            CREATE POLICY cap ON docs AS RESTRICTIVE USING ({cap});"
            ),
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                    .expect("a caller setting"),
                SessionSetting::value(
                    "app.bot_list",
                    SettingValue::Set {
                        element: DataType::Text,
                        packing: SetPacking::Delimited(",".into()),
                    },
                )
                .expect("a set setting"),
            ],
        )
        .expect("a deployment");
        let docs = table(&database, "docs");
        let rule = read_rule(&database, docs, &["id"], "app").expect("a rule");
        let request = |list: &str| Request {
            role: "app".into(),
            settings: BTreeMap::from([
                ("app.user_id".into(), "bob".into()),
                ("app.bot_list".into(), list.into()),
            ]),
        };
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("owner".into(), Some("bob".into())),
        ]
        .into_iter()
        .collect();
        for (list, holds) in [
            ("docs:read", true),
            ("notes:read,docs:read", true),
            ("notes:read", false),
            ("", false),
        ] {
            let expected = if holds {
                "((owner = current_setting('app.user_id', true)))"
            } else {
                "false"
            };
            assert_eq!(
                rule.settled(&database, &deployment, docs, &request(list))
                    .expect("the rule settles"),
                condition(expected),
                "{cap} {list:?}"
            );
            let answer = crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                &request(list),
                Some(&row),
                None,
            )
            .expect("the row is judged");
            let expected = if holds {
                crate::Answer::Allowed
            } else {
                crate::Answer::Filtered
            };
            assert_eq!(answer, expected, "{cap} {list:?}");
        }
    }
}
