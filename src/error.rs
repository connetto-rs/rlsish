use alloc::string::String;

use sql_traits::errors::{HelperSetError, LookupError, RowSecurityError};

/// Why rlsish could not answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The schema could not answer a lookup.
    #[error(transparent)]
    Lookup(#[from] LookupError),
    /// The schema could not say which policies apply.
    #[error(transparent)]
    RowSecurity(#[from] RowSecurityError),
    /// The request acts as a role the schema never declares.
    #[error("the role `{0}` is not declared")]
    UndeclaredRole(String),
    /// The statement names a column the table does not have.
    #[error("the table has no column `{0}`")]
    UnknownColumn(String),
    /// The image carries no value for a column of the table.
    #[error("the image carries no value for column `{0}`")]
    MissingColumn(String),
    /// A carried value cannot be parsed as its column's type.
    #[error("cannot parse column `{column}` ({message})")]
    ColumnParse {
        /// The column carrying the value.
        column: String,
        /// The parser's error.
        message: String,
    },
    /// A row could not supply a carried cell.
    #[error("cannot read row ({0})")]
    Row(String),
    /// The predicate VM could not evaluate a gate.
    #[error("cannot evaluate gate ({0})")]
    Vm(String),
    /// A gate reads a row version the caller did not supply.
    #[error("the statement needs the {0} row")]
    MissingImage(&'static str),
    /// A composed policy predicate does not parse.
    #[error(transparent)]
    Predicate(#[from] sqlparser::parser::ParserError),
    /// A policy, helper or [`Read`](crate::Read) names a relation the schema
    /// does not hold.
    #[error("no relation `{0}` is declared")]
    UnresolvedRelation(String),
    /// A `SECURITY DEFINER` helper or a view reads as an owner the schema does
    /// not name.
    #[error("`{0}` has no declared owner")]
    UnsettledOwner(String),
    /// An expression is no membership filter rlsish describes.
    #[error("not a membership filter: {0}")]
    NotATerm(&'static str),
    /// A condition compares a column with a request setting the deployment
    /// cannot answer it for.
    #[error(transparent)]
    Comparison(#[from] HelperSetError),
    /// A gate raises on every row for the request holding no caller.
    #[error("`{clause}` raises for the caller holding no `{setting}`")]
    AbsentCallerRaises {
        /// The setting read at its declared absent value.
        setting: String,
        /// The leaf of the gate that raises.
        clause: String,
    },
    /// A residual statement names an object in a schema on which the acting
    /// role holds no `USAGE`. PostgreSQL resolved the stored policy when it
    /// was created and asks the reader for none, while the residual resolves
    /// the name again as the reader and would raise `42501`.
    #[error("the residual names schema `{0}`, on which the acting role holds no USAGE")]
    UnusableSchema(String),
    /// A residual statement reads a system column, which the row it binds
    /// lacks.
    #[error("the residual reads system column `{0}`, which the bound row lacks")]
    SystemColumn(String),
    /// A gate reads a column an insert leaves to a sequence, whose value
    /// PostgreSQL draws only as it writes the row.
    #[error("the residual reads column `{0}`, which the insert leaves to a sequence")]
    SequenceDrawn(String),
    /// A gate reads a column a `BEFORE` row trigger of an update may assign,
    /// so PostgreSQL answers by running the update, which cannot name its
    /// row for this reason.
    #[error("the residual update cannot name its row: {0}")]
    UnlocatedUpdate(String),
    /// A [`Judge`](crate::Judge) is asked for a request acting as another
    /// role than the one it was prepared for.
    #[error("the judge is prepared for role `{prepared}`, not `{requested}`")]
    UnpreparedRole {
        /// The role the judge was prepared for.
        prepared: String,
        /// The role the request acts as.
        requested: String,
    },
}
