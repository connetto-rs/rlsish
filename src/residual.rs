use alloc::{format, string::String, vec::Vec};

use sql_traits::prelude::*;

use crate::{
    Answer, Error, Image, Statement,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE, predicate, quote_identifier},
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
}
