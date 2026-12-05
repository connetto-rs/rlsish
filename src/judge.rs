use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt::Write, ops::ControlFlow};

use sql_traits::prelude::*;
use sqlparser::{
    ast::{
        CastKind, DataType, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, Value,
        visit_expressions_mut,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::{Error, Image, Request};

pub(crate) const INSUFFICIENT_PRIVILEGE: &str = "42501";
pub(crate) const INFINITE_RECURSION: &str = "42P17";

/// A statement on one row of a table, with the columns it reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Statement<'a> {
    /// `SELECT` of `columns`.
    Select {
        /// The columns read.
        columns: &'a [&'a str],
    },
    /// `SELECT ... FOR UPDATE` of `columns`, or another locking read.
    SelectLocking {
        /// The columns read.
        columns: &'a [&'a str],
    },
    /// `INSERT` of `columns`.
    Insert {
        /// The columns given a value.
        columns: &'a [&'a str],
    },
    /// `UPDATE` setting `sets` and reading `reads` in `WHERE`, `SET` or `RETURNING`.
    Update {
        /// The columns read.
        reads: &'a [&'a str],
        /// The columns set.
        sets: &'a [&'a str],
    },
    /// `DELETE` reading `reads` in `WHERE` or `RETURNING`.
    Delete {
        /// The columns read.
        reads: &'a [&'a str],
    },
}

impl Statement<'_> {
    pub(crate) fn row_statement(self) -> RowStatement {
        match self {
            Self::Select { .. } => RowStatement::Select,
            Self::SelectLocking { .. } => RowStatement::SelectLocking,
            Self::Insert { .. } => RowStatement::Insert { returning: false },
            Self::Update { reads, .. } => RowStatement::Update {
                reads: !reads.is_empty(),
            },
            Self::Delete { reads } => RowStatement::Delete {
                reads: !reads.is_empty(),
            },
        }
    }

    /// Whether `role` holds every privilege the statement needs on `table`.
    pub(crate) fn privileged<DB: DatabaseLike>(
        self,
        database: &DB,
        table: &DB::Table,
        role: &DB::Role,
    ) -> Result<bool, Error> {
        let held = table.privileges(role, database)?;
        let all = |privilege: &ColumnPrivilege<&DB::Column>, columns: &[&str]| {
            columns.iter().try_fold(true, |all, name| {
                let column = table
                    .column(name, database, IdentifierCase::AsWritten)?
                    .ok_or_else(|| Error::UnknownColumn((*name).into()))?;
                Ok::<_, Error>(all && privilege.on_column(column))
            })
        };
        // Naming no column needs the privilege on some column, as PostgreSQL checks it.
        let named = |privilege: &ColumnPrivilege<&DB::Column>, columns: &[&str]| {
            if columns.is_empty() {
                Ok(privilege.on_any_column())
            } else {
                all(privilege, columns)
            }
        };
        Ok(match self {
            Self::Select { columns } => named(&held.select, columns)?,
            Self::SelectLocking { columns } => {
                named(&held.select, columns)? && held.update.on_any_column()
            }
            Self::Insert { columns } => named(&held.insert, columns)?,
            Self::Update { reads, sets } => all(&held.select, reads)? && named(&held.update, sets)?,
            Self::Delete { reads } => held.delete && all(&held.select, reads)?,
        })
    }
}

/// What a statement does to one row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Answer {
    /// The read returns the row, or the write changes it.
    Allowed,
    /// The read leaves the row out, or the write leaves it alone.
    Filtered,
    /// The statement aborts with this SQLSTATE.
    Raised(String),
    /// The row alone does not settle a policy, so PostgreSQL answers through
    /// [`residual`](crate::residual).
    Undecided,
}

/// What `statement` does to one row of `table` when `request` runs it.
///
/// `existing` is the row before the statement, which reads, updates and
/// deletes judge, and `resulting` the row it writes, which inserts and updates
/// judge. Privileges and exemptions settle exactly. A policy settles when the
/// row and the request alone fix its value, its subqueries and the helpers the
/// evaluator does not see through leaving it [`Answer::Undecided`].
///
/// # Errors
///
/// Returns an [`Error`] when the schema cannot answer, the role is not
/// declared, or a gate reads a row version not supplied.
pub fn judge<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    statement: Statement<'_>,
    request: &Request,
    existing: Option<&Image>,
    resulting: Option<&Image>,
) -> Result<Answer, Error> {
    let role = database
        .role(&request.role)
        .ok_or_else(|| Error::UndeclaredRole(request.role.clone()))?;
    if !statement.privileged(database, table, role)? {
        return Ok(Answer::Raised(INSUFFICIENT_PRIVILEGE.into()));
    }
    let gates = match table.row_security(statement.row_statement(), role, database)? {
        RowSecurity::Exempt(_) => return Ok(Answer::Allowed),
        RowSecurity::InfiniteRecursion { .. } => {
            return Ok(Answer::Raised(INFINITE_RECURSION.into()));
        }
        RowSecurity::Gated(gates) => gates,
    };
    for failure in [GateFailure::Filter, GateFailure::Raise] {
        let mut truths = Vec::new();
        for gate in gates.iter().filter(|gate| gate.failure() == failure) {
            let image = match gate.row() {
                RowVersion::Existing => existing.ok_or(Error::MissingImage("existing"))?,
                RowVersion::Inserted | RowVersion::Updated => {
                    resulting.ok_or(Error::MissingImage("resulting"))?
                }
            };
            truths.push(truth(
                database,
                deployment,
                table,
                parse(&predicate(gate))?,
                request,
                image,
            )?);
        }
        let calm = truths.iter().all(|truth| truth.raising == Raising::Never);
        if calm && truths.iter().any(|truth| !truth.outcomes.truth) {
            return Ok(match failure {
                GateFailure::Filter => Answer::Filtered,
                GateFailure::Raise => Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
            });
        }
        if !calm || truths.iter().any(|truth| truth.outcomes != Outcomes::TRUE) {
            return Ok(Answer::Undecided);
        }
    }
    Ok(Answer::Allowed)
}

/// A gate's policies composed as PostgreSQL applies them, the permissive ones
/// under `OR`, the restrictive ones under `AND` onto that, and nothing
/// permitted without a permissive one.
pub(crate) fn predicate<P>(gate: &RowGate<'_, P>) -> String {
    if gate.permissive().is_empty() {
        return "false".into();
    }
    let permissive: Vec<String> = gate
        .permissive()
        .iter()
        .map(|term| format!("({})", term.expression().expression()))
        .collect();
    let mut predicate = format!("({})", permissive.join(" OR "));
    for term in gate.restrictive() {
        let _ = write!(predicate, " AND ({})", term.expression().expression());
    }
    predicate
}

/// What `expression` can evaluate to on the row `image` holds, read by `request`.
pub(crate) fn truth<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    mut expression: Expr,
    request: &Request,
    image: &Image,
) -> Result<ExpressionTruth, Error> {
    let _ = visit_expressions_mut(&mut expression, |expression| {
        if acting_role_read(expression) {
            *expression = Expr::Value(Value::SingleQuotedString(request.role.clone()).into());
        } else if login_role_read(expression) {
            *expression =
                Expr::Value(Value::SingleQuotedString(deployment.login_role().into()).into());
        } else if let Some(value) = setting_read(expression).and_then(|name| {
            request
                .settings
                .iter()
                .find(|(set, _)| set.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        }) {
            *expression = Expr::Cast {
                kind: CastKind::Cast,
                expr: Box::new(Expr::Value(Value::SingleQuotedString(value.clone()).into())),
                data_type: DataType::Text,
                format: None,
            };
        }
        ControlFlow::<()>::Continue(())
    });
    let mut pins = Vec::new();
    for column in table.columns(database)? {
        let name = column.stored_column_name();
        let Some(value) = image.value(&name) else {
            continue;
        };
        let pin = match value {
            None => format!("{} IS NULL", quote_identifier(&name)),
            Some(value) => format!(
                "{} = CAST({} AS {})",
                quote_identifier(&name),
                quote_literal(value),
                column.data_type(database).name(database)
            ),
        };
        if let Ok(pin) = parse(&pin) {
            pins.push(pin);
        }
    }
    let mut assumptions: Vec<Assumption<'_, DB>> = pins
        .iter()
        .map(|pin| Assumption::Expression {
            expression: pin,
            outcomes: Outcomes::TRUE,
        })
        .collect();
    assumptions.push(Assumption::Deployment(deployment));
    Ok(table.truth_under(
        database,
        &expression,
        IdentifierCase::AsWritten,
        &assumptions,
    )?)
}

/// The setting `expression` reads when it is `current_setting` of a name
/// written in place.
pub(crate) fn setting_read(expression: &Expr) -> Option<&str> {
    let Expr::Function(function) = expression else {
        return None;
    };
    let FunctionArguments::List(list) = &function.args else {
        return None;
    };
    let (FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(name))), rest) =
        list.args.split_first()?
    else {
        return None;
    };
    let Value::SingleQuotedString(name) = &name.value else {
        return None;
    };
    let plain = match rest {
        [] => true,
        [FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(flag)))] => {
            matches!(flag.value, Value::Boolean(_))
        }
        _ => false,
    };
    (plain
        && function.name.0.len() == 1
        && function
            .name
            .to_string()
            .eq_ignore_ascii_case("current_setting"))
    .then_some(name.as_str())
}

/// Whether `expression` reads the role the session acts as.
pub(crate) fn acting_role_read(expression: &Expr) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    matches!(function.args, FunctionArguments::None)
        && function.name.0.len() == 1
        && ["current_user", "current_role", "user"]
            .iter()
            .any(|name| function.name.to_string().eq_ignore_ascii_case(name))
}

/// Whether `expression` reads the role the session logged in as.
fn login_role_read(expression: &Expr) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    matches!(function.args, FunctionArguments::None)
        && function.name.0.len() == 1
        && function
            .name
            .to_string()
            .eq_ignore_ascii_case("session_user")
}

pub(crate) fn parse(sql: &str) -> Result<Expr, Error> {
    Ok(Parser::new(&PostgreSqlDialect {})
        .try_with_sql(sql)?
        .parse_expr()?)
}

pub(crate) fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec};

    use super::*;

    #[test]
    fn a_setting_read_through_nullif_settles_the_row() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs
                USING (owner = NULLIF(current_setting('app.user_id', true), ''));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value(
                    "app.user_id",
                    SettingValue::Caller(sqlparser::ast::DataType::Text),
                )
                .expect("a caller setting"),
            ],
        )
        .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("owner".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let answer = |user: &str| {
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("alice"), Answer::Allowed);
        assert_eq!(answer("bob"), Answer::Filtered);
    }

    #[test]
    fn session_user_reads_the_login_role() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE login;
            CREATE ROLE app;
            GRANT app TO login;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY logged ON docs USING (session_user = owner);",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("login", ["app"], vec![]).expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let answer = |owner: &str| {
            let row: Image = [
                ("id".into(), Some("1".into())),
                ("owner".into(), Some(owner.into())),
            ]
            .into_iter()
            .collect();
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::new(),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("login"), Answer::Allowed);
        assert_eq!(answer("app"), Answer::Filtered);
    }

    #[test]
    fn an_image_names_each_column_as_postgresql_stores_it() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE TABLE Docs (Id INT PRIMARY KEY, OwnerId TEXT);
            GRANT SELECT ON Docs TO app;
            ALTER TABLE Docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON Docs USING (OwnerId = current_setting('app.user_id', true));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value(
                    "app.user_id",
                    SettingValue::Caller(sqlparser::ast::DataType::Text),
                )
                .expect("a caller setting"),
            ],
        )
        .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("ownerid".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let answer = |user: &str| {
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["Id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("alice"), Answer::Allowed);
        assert_eq!(answer("bob"), Answer::Filtered);
    }

    #[test]
    fn a_statement_naming_no_column_needs_the_privilege_on_some_column() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE columns_only;
            CREATE ROLE ungranted;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT (id), INSERT (id), UPDATE (id) ON docs TO columns_only;",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("columns_only", ["columns_only", "ungranted"], vec![])
            .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [("id".into(), Some("1".into())), ("owner".into(), None)]
            .into_iter()
            .collect();
        let answer = |role: &str, statement: Statement<'_>| {
            let (existing, resulting) = match statement {
                Statement::Insert { .. } => (None, Some(&row)),
                _ => (Some(&row), None),
            };
            crate::judge(
                &database,
                &deployment,
                docs,
                statement,
                &Request {
                    role: role.into(),
                    settings: BTreeMap::new(),
                },
                existing,
                resulting,
            )
            .expect("the row is judged")
        };
        let denied = Answer::Raised(INSUFFICIENT_PRIVILEGE.into());
        for statement in [
            Statement::Select { columns: &[] },
            Statement::SelectLocking { columns: &[] },
            Statement::Insert { columns: &[] },
        ] {
            assert_eq!(answer("columns_only", statement), Answer::Allowed);
            assert_eq!(answer("ungranted", statement), denied);
        }
    }
}
