use alloc::{format, string::String, vec::Vec};

use sql_traits::prelude::*;

use crate::{
    Answer, Error, Image, Statement,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE, predicate, quote_identifier},
};

/// One gate as a statement PostgreSQL runs as the acting role, with the
/// request's settings set.
#[derive(Debug, Clone, PartialEq, Eq)]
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
                match gates.iter().zip(passes).find(|(_, passes)| !**passes) {
                    None => Answer::Allowed,
                    Some((gate, _)) if gate.raises => Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
                    Some(_) => Answer::Filtered,
                }
            }
        }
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
        image.composite(table.columns(database)?.map(ColumnLike::column_name))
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
    let relation = match table.table_schema() {
        Some(schema) => format!(
            "{}.{}",
            quote_identifier(schema),
            quote_identifier(table.table_name())
        ),
        None => quote_identifier(table.table_name()),
    };
    let mut residual: Vec<ResidualGate> = gates
        .iter()
        .map(|gate| ResidualGate {
            resulting: gate.row() != RowVersion::Existing,
            raises: gate.failure() == GateFailure::Raise,
            sql: format!(
                "SELECT COALESCE(({}), false) FROM (SELECT (CAST($1 AS {relation})).*) AS {}",
                predicate(gate),
                quote_identifier(table.table_name())
            ),
        })
        .collect();
    residual.sort_by_key(|gate| gate.raises);
    Ok(Residual::Gates(residual))
}
