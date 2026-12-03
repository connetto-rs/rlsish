use alloc::string::String;

use sql_traits::errors::{LookupError, RowSecurityError};

/// Why a row could not be judged.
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
    /// A gate reads a row version the caller did not supply.
    #[error("the statement needs the {0} row")]
    MissingImage(&'static str),
    /// A composed policy predicate does not parse back.
    #[error(transparent)]
    Predicate(#[from] sqlparser::parser::ParserError),
}
