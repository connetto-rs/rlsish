use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::ops::ControlFlow;

use sql_traits::{prelude::*, utils::identifier_resolution::stored_identifier};
use sqlparser::ast::{DataType, Expr, visit_expressions, visit_relations};

use crate::{
    Answer, Error, Image, Statement,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE, predicate, quote_identifier},
    reads::target,
};

/// One gate as a statement PostgreSQL runs as the acting role, with the
/// request's settings set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ResidualGate {
    /// Whether the gate reads the row the statement writes, rather than the
    /// row before it.
    pub resulting: bool,
    /// Whether failing the gate aborts the statement, rather than filtering
    /// the row.
    pub raises: bool,
    /// `SELECT` of one boolean, the row bound to `$1` as
    /// [`ResidualGate::row`] spells it.
    pub sql: String,
}

/// What PostgreSQL answers for a statement's policies.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Residual {
    /// No policy applies.
    Exempt,
    /// PostgreSQL refuses the statement with this SQLSTATE.
    Raised(String),
    /// These gates, the filtering ones first.
    Gates(Vec<ResidualGate>),
}

impl Residual {
    /// The answer once PostgreSQL answered each gate in order, `false` where it
    /// does not pass.
    ///
    /// # Panics
    ///
    /// Panics when `passes` answers fewer gates than [`Residual::Gates`] holds.
    #[must_use]
    pub fn answer(&self, passes: &[bool]) -> Answer {
        match self {
            Self::Exempt => Answer::Allowed,
            Self::Raised(sqlstate) => Answer::Raised(sqlstate.clone()),
            Self::Gates(gates) => {
                assert_eq!(gates.len(), passes.len(), "every gate needs its answer");
                gated(gates, passes.iter().copied())
            }
        }
    }
}

/// The answer once PostgreSQL answered each of `gates` in order.
pub(crate) fn gated(gates: &[ResidualGate], passes: impl IntoIterator<Item = bool>) -> Answer {
    match gates.iter().zip(passes).find(|(_, passes)| !*passes) {
        None => Answer::Allowed,
        Some((gate, _)) if gate.raises => Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
        Some(_) => Answer::Filtered,
    }
}

impl ResidualGate {
    /// `image` as the gate's statement binds it to `$1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingColumn`] when `image` lacks a column of `table`.
    pub fn row<DB: DatabaseLike>(
        database: &DB,
        table: &DB::Table,
        image: &Image,
    ) -> Result<String, Error> {
        image.composite(table.columns(database)?.map(ColumnLike::stored_column_name))
    }
}

/// The policies `statement` on `table` runs when `role` acts, as statements
/// PostgreSQL answers.
///
/// # Errors
///
/// Returns an [`Error`] when the schema cannot answer, the role is not
/// declared, or the statement names a column the table does not have.
pub fn residual<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<Residual, Error> {
    rendered(
        database,
        table,
        statement,
        role,
        |predicate, relation, alias| {
            Ok(format!(
                "SELECT COALESCE(({predicate}), false) FROM (SELECT (CAST($1 AS {relation})).*) AS {alias}"
            ))
        },
    )
}

/// The policies `statement` on `table` runs when `role` acts, each gate's
/// statement rendered by `render` from its predicate, the table's relation
/// and the alias the predicate reads the row's columns under.
pub(crate) fn rendered<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
    mut render: impl FnMut(String, &str, &str) -> Result<String, Error>,
) -> Result<Residual, Error> {
    let role = database
        .role(role)
        .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
    if !statement.privileged(database, table, role)? {
        return Ok(Residual::Raised(INSUFFICIENT_PRIVILEGE.into()));
    }
    let gates = match table.row_security(statement.row_statement(), role, database)? {
        RowSecurity::Exempt(_) => return Ok(Residual::Exempt),
        RowSecurity::InfiniteRecursion { .. } => {
            return Ok(Residual::Raised(INFINITE_RECURSION.into()));
        }
        RowSecurity::Gated(gates) => gates,
    };
    let name = quote_identifier(&table.stored_table_name());
    let relation = match table.stored_table_schema() {
        Some(schema) => format!("{}.{name}", quote_identifier(&schema)),
        None => name.clone(),
    };
    let mut residual = Vec::with_capacity(gates.len());
    for term in gates
        .iter()
        .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
    {
        if let Some(schema) = unusable_schema(database, term.expression().expression(), role)? {
            return Err(Error::UnusableSchema(schema));
        }
    }
    for gate in &gates {
        residual.push(ResidualGate {
            resulting: gate.row() != RowVersion::Existing,
            raises: gate.failure() == GateFailure::Raise,
            sql: render(predicate(gate), &relation, &name)?,
        });
    }
    residual.sort_by_key(|gate| gate.raises);
    Ok(Residual::Gates(residual))
}

/// The first schema outside `pg_catalog` holding an object `expression`
/// names, a called function, a read relation or a type cast to, on which
/// `role` holds no `USAGE`.
fn unusable_schema<DB: DatabaseLike>(
    database: &DB,
    expression: &Expr,
    role: &DB::Role,
) -> Result<Option<String>, Error> {
    let refused = |schema: Option<Cow<'_, str>>| {
        let schema = schema.unwrap_or(Cow::Borrowed("public"));
        let usable = schema.eq_ignore_ascii_case("pg_catalog")
            || database
                .schema(&schema)
                .is_none_or(|found| found.has_usage(role, database));
        (!usable).then(|| schema.into_owned())
    };
    let named = visit_expressions(expression, |expression| {
        let refusal = match expression {
            Expr::Function(call) => {
                match database.functions_reached_by(call, IdentifierCase::AsWritten) {
                    Err(error) => return ControlFlow::Break(Err(error.into())),
                    Ok(mut reached) => reached.find_map(|function| {
                        if function.origin(database) == CatalogOrigin::Builtin {
                            return None;
                        }
                        let name = function.target_name();
                        refused(
                            name.schema()
                                .map(|schema| stored_identifier(schema, name.schema_is_quoted())),
                        )
                    }),
                }
            }
            Expr::Cast {
                data_type: DataType::Custom(name, _),
                ..
            } => target(name).and_then(|name| {
                name.schema().and_then(|schema| {
                    refused(Some(stored_identifier(schema, name.schema_is_quoted())))
                })
            }),
            _ => None,
        };
        refusal.map_or(ControlFlow::Continue(()), |schema| {
            ControlFlow::Break(Ok(schema))
        })
    });
    if let ControlFlow::Break(found) = named {
        return found.map(Some);
    }
    let read = visit_relations(expression, |name| {
        let Some(name) = target(name) else {
            return ControlFlow::Continue(());
        };
        let schema = match database.resolve_target_relation(name, IdentifierCase::AsWritten) {
            Err(error) => return ControlFlow::Break(Err(error.into())),
            Ok(Some(Relation::Table(table) | Relation::ForeignTable(table))) => {
                refused(table.stored_table_schema())
            }
            Ok(Some(Relation::View(view))) => refused(
                view.view_schema()
                    .map(|schema| stored_identifier(schema, view.view_schema_is_quoted())),
            ),
            Ok(_) => None,
        };
        schema.map_or(ControlFlow::Continue(()), |schema| {
            ControlFlow::Break(Ok(schema))
        })
    });
    match read {
        ControlFlow::Break(found) => found.map(Some),
        ControlFlow::Continue(()) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;

    #[test]
    fn a_gate_names_its_relation_and_row_as_postgresql_stores_them() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE SCHEMA Crm;
            CREATE TABLE Crm.Docs (Id INT PRIMARY KEY, OwnerId TEXT);
            GRANT SELECT ON Crm.Docs TO app;
            ALTER TABLE Crm.Docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON Crm.Docs USING (OwnerId = current_user);",
        )
        .expect("the schema parses");
        let docs = database.tables().next().expect("the table exists");
        let Residual::Gates(gates) = residual(
            &database,
            docs,
            Statement::Select { columns: &["Id"] },
            "app",
        )
        .expect("the residual") else {
            panic!("the policy gates the read");
        };
        let [gate] = &gates[..] else {
            panic!("one gate in {gates:?}");
        };
        assert!(
            gate.sql
                .ends_with("FROM (SELECT (CAST($1 AS \"crm\".\"docs\")).*) AS \"docs\""),
            "{}",
            gate.sql
        );
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("ownerid".into(), Some("app".into())),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            ResidualGate::row(&database, docs, &row).expect("the row binds"),
            "(\"1\",\"app\")"
        );
    }

    #[test]
    fn a_residual_naming_a_schema_the_role_cannot_use_is_refused() {
        let schema = |grant: &str, policy: &str| {
            ParserDB::parse::<PostgreSqlDialect>(&format!(
                "CREATE ROLE app;
                CREATE SCHEMA auth;
                CREATE FUNCTION auth.uid() RETURNS TEXT LANGUAGE sql STABLE
                    AS 'SELECT current_setting(''app.user_id'', true)';
                CREATE TABLE auth.members (user_id TEXT);
                CREATE TABLE profiles (id INT PRIMARY KEY, user_id TEXT);
                GRANT SELECT ON profiles, auth.members TO app;
                {grant}
                ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
                CREATE POLICY own ON profiles USING ({policy});"
            ))
            .expect("the schema parses")
        };
        for policy in [
            "user_id = auth.uid()",
            "EXISTS (SELECT 1 FROM auth.members m WHERE m.user_id = profiles.user_id)",
        ] {
            let answer = |database: &ParserDB| {
                let profiles = database
                    .tables()
                    .find(|table| table.table_name() == "profiles")
                    .expect("the table exists");
                residual(
                    database,
                    profiles,
                    Statement::Select { columns: &["id"] },
                    "app",
                )
            };
            assert!(
                matches!(
                    answer(&schema("", policy)),
                    Err(Error::UnusableSchema(schema)) if schema == "auth"
                ),
                "{policy}"
            );
            assert!(
                matches!(
                    answer(&schema("GRANT USAGE ON SCHEMA auth TO app;", policy)),
                    Ok(Residual::Gates(_))
                ),
                "{policy}"
            );
        }
    }
}
