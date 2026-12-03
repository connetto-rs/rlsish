use alloc::{collections::BTreeMap, string::String};

use crate::Error;

/// One version of a row, each column named as PostgreSQL stores it and its
/// value as PostgreSQL's text output spells it, `None` for `NULL`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    values: BTreeMap<String, Option<String>>,
}

impl Image {
    /// The value of `column`, or `None` when the image does not carry it.
    #[must_use]
    pub fn value(&self, column: &str) -> Option<Option<&str>> {
        self.values.get(column).map(Option::as_deref)
    }

    /// The row as a composite literal over `columns` in order, as
    /// `CAST($1 AS table)` reads it.
    pub(crate) fn composite(
        &self,
        columns: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<String, Error> {
        let mut literal = String::from("(");
        for (position, column) in columns.into_iter().enumerate() {
            if position > 0 {
                literal.push(',');
            }
            let column = column.as_ref();
            let value = self
                .value(column)
                .ok_or_else(|| Error::MissingColumn(column.into()))?;
            if let Some(value) = value {
                literal.push('"');
                for character in value.chars() {
                    if matches!(character, '"' | '\\') {
                        literal.push('\\');
                    }
                    literal.push(character);
                }
                literal.push('"');
            }
        }
        literal.push(')');
        Ok(literal)
    }
}

impl FromIterator<(String, Option<String>)> for Image {
    fn from_iter<I: IntoIterator<Item = (String, Option<String>)>>(values: I) -> Self {
        Self {
            values: values.into_iter().collect(),
        }
    }
}
