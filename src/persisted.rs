//! Expressions stored as the SQL text PostgreSQL reads, parsed back on load.

use alloc::{boxed::Box, string::String, vec::Vec};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sqlparser::ast::Expr;

use crate::judge::parse;

/// An expression serialized as its text.
struct Text<'e>(&'e Expr);

impl Serialize for Text<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}

/// Parses `text` back into the expression it spells.
fn expression<'de, D: Deserializer<'de>>(text: &str) -> Result<Expr, D::Error> {
    parse(text).map_err(D::Error::custom)
}

/// One boxed expression as its text.
pub(crate) mod boxed {
    use super::{Box, Deserialize, Deserializer, Expr, Serialize, Serializer, String, Text};

    /// Stores `expression` as its text.
    pub(crate) fn serialize<S: Serializer>(
        expression: &Expr,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Text(expression).serialize(serializer)
    }

    /// Reads an expression back from its text.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Box<Expr>, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::expression::<D>(&text).map(Box::new)
    }
}

/// A list of expressions, each as its text.
pub(crate) mod listed {
    use super::{Deserialize, Deserializer, Expr, Serializer, String, Text, Vec};

    /// Stores each of `expressions` as its text.
    pub(crate) fn serialize<S: Serializer>(
        expressions: &[Expr],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(expressions.iter().map(Text))
    }

    /// Reads each expression back from its text.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Expr>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| super::expression::<D>(text))
            .collect()
    }
}
