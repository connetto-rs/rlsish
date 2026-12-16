use alloc::{
    borrow::Cow,
    collections::BTreeMap,
    string::{String, ToString},
};

use sql_predicate_vm::{
    ColumnId, Row as VmRow,
    backend::{
        DeclaredType, Postgres, Value,
        pg_text::{CellText, CellValueError, cell_text, cell_value},
    },
};

use crate::Error;

/// A row with PostgreSQL text available to the symbolic engine.
pub trait Row: VmRow<Postgres> {
    /// Reads a cell as PostgreSQL text, absent when the row does not carry it.
    ///
    /// # Errors
    ///
    /// Returns the row's error when its cell cannot be read.
    fn cell_text(&self, column: ColumnId) -> Result<Option<CellText>, Self::Error> {
        self.cell(column).map(|value| cell_text(&value))
    }
}

#[derive(Debug)]
pub(crate) struct ImageColumn {
    pub(crate) name: String,
    pub(crate) declared: Option<DeclaredType>,
}

/// An [`Image`] read through its table's column types.
#[derive(Debug, Clone, Copy)]
pub struct ImageRow<'image> {
    image: &'image Image,
    columns: &'image [ImageColumn],
}

impl<'image> ImageRow<'image> {
    pub(crate) fn new(image: &'image Image, columns: &'image [ImageColumn]) -> Self {
        Self { image, columns }
    }
}

impl VmRow<Postgres> for ImageRow<'_> {
    type Error = Error;

    fn cell(&self, column: ColumnId) -> Result<Cow<'_, Value<Postgres>>, Error> {
        let Some(column) = self.columns.get(usize::from(column)) else {
            return Ok(Cow::Owned(Value::Missing));
        };
        let text = match self.image.value(&column.name) {
            None => return Ok(Cow::Owned(Value::Missing)),
            Some(None) => return Ok(Cow::Owned(Value::Null)),
            Some(Some(text)) => text,
        };
        let Some(declared) = column.declared else {
            return Ok(Cow::Owned(Value::Missing));
        };
        match cell_value(text, declared) {
            Ok(value) => Ok(Cow::Owned(value)),
            Err(CellValueError::Unmodelled(_)) => Ok(Cow::Owned(Value::Missing)),
            Err(CellValueError::Refused(sqlstate)) => Err(Error::ColumnParse {
                column: column.name.clone(),
                message: sqlstate.to_string(),
            }),
        }
    }
}

impl Row for ImageRow<'_> {
    fn cell_text(&self, column: ColumnId) -> Result<Option<CellText>, Error> {
        Ok(self
            .columns
            .get(usize::from(column))
            .and_then(|column| self.image.value(&column.name))
            .map(|value| value.map_or(CellText::Null, |text| CellText::Text(text.into()))))
    }
}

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

#[cfg(test)]
mod tests {
    use super::{Image, ImageColumn, ImageRow};
    use crate::Error;
    use sql_predicate_vm::{
        Row,
        backend::{DeclaredType, IntWidth, Value},
    };

    #[test]
    fn invalid_carried_values_return_column_errors() {
        for (declared, text) in [
            (DeclaredType::Int(IntWidth::ThirtyTwo), "not-an-integer"),
            (DeclaredType::Int(IntWidth::Sixteen), "40000"),
            (DeclaredType::Bool, "not-a-boolean"),
            (DeclaredType::Uuid, "not-a-uuid"),
            (DeclaredType::Bytes, "\\xzz"),
        ] {
            let columns = [ImageColumn {
                name: "value".into(),
                declared: Some(declared),
            }];
            let image = Image::from_iter([("value".into(), Some(text.into()))]);
            assert!(matches!(
                ImageRow::new(&image, &columns).cell(0),
                Err(Error::ColumnParse { column, .. }) if column == "value"
            ));
        }
    }

    #[test]
    fn values_the_vm_cannot_hold_retain_their_text_for_the_engine() {
        for (declared, text) in [
            (DeclaredType::Timestamp, "infinity"),
            (DeclaredType::Date, "-infinity"),
            (DeclaredType::Json, "{\"a\": 1}"),
        ] {
            let columns = [ImageColumn {
                name: "value".into(),
                declared: Some(declared),
            }];
            let image = Image::from_iter([("value".into(), Some(text.into()))]);
            assert!(
                matches!(
                    ImageRow::new(&image, &columns).cell(0).as_deref(),
                    Ok(Value::Missing)
                ),
                "{declared:?} {text}"
            );
        }
    }

    #[test]
    fn unsupported_scalars_retain_their_text_for_the_engine() {
        let columns = [ImageColumn {
            name: "value".into(),
            declared: None,
        }];
        let carried = Image::from_iter([("value".into(), Some("opaque".into()))]);
        assert!(matches!(
            ImageRow::new(&carried, &columns).cell(0).as_deref(),
            Ok(Value::Missing)
        ));
        assert_eq!(
            super::Row::cell_text(&ImageRow::new(&carried, &columns), 0).expect("the carried text"),
            Some(sql_predicate_vm::backend::pg_text::CellText::Text(
                "opaque".into()
            )),
        );
        let absent = Image::default();
        assert!(matches!(
            ImageRow::new(&absent, &columns).cell(0).as_deref(),
            Ok(Value::Missing)
        ));
        let null = Image::from_iter([("value".into(), None)]);
        assert!(matches!(
            ImageRow::new(&null, &columns).cell(0).as_deref(),
            Ok(Value::Null)
        ));
    }
}
