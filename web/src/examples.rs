//! The examples the pills load, one per section of rlsish's `FORMS.md`, read
//! from its text so a documented form is always a loadable one.

const FORMS: &str = include_str!("../../FORMS.md");

/// The schema `tests/forms/judged.rs` puts before every form's SQL.
const PRELUDE: &str = "CREATE ROLE app;
CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, org INT);
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
";

/// Which part of `FORMS.md` a form comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Answered from the row.
    Settled,
    /// Left to PostgreSQL.
    Residual,
}

/// One documented form, ready to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Example {
    /// The section heading.
    pub label: String,
    pub group: Group,
    /// The whole schema, the `docs` prelude included.
    pub sql: String,
    /// The request settings of the section's first judgement.
    pub settings: Vec<(String, String)>,
    /// The `docs` row of the section's first judgement, as column and value.
    pub row: Vec<(String, String)>,
}

/// Every form `FORMS.md` documents, in its order.
pub fn examples() -> Vec<Example> {
    let mut examples = Vec::new();
    let mut group = Group::Settled;
    let mut section: Option<(String, Group, String)> = None;
    let mut fenced = false;
    for line in FORMS.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
        }
        let heading = if fenced { None } else { line.strip_prefix('#') };
        match heading {
            Some(title) if title.starts_with("# ") || title.starts_with(' ') => {
                examples.extend(
                    section
                        .take()
                        .and_then(|(label, group, text)| example(label, group, &text)),
                );
                if let Some(subsection) = title.strip_prefix("# ") {
                    section = Some((subsection.trim().to_owned(), group, String::new()));
                } else if title.trim() == "Left to PostgreSQL" {
                    group = Group::Residual;
                }
            }
            _ => {
                if let Some((_, _, text)) = &mut section {
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
    }
    examples.extend(section.and_then(|(label, group, text)| example(label, group, &text)));
    examples
}

/// The form a section's example reads, `None` where the section holds none.
fn example(label: String, group: Group, section: &str) -> Option<Example> {
    let sql = between(section, "let sql = \"", "\";")?;
    let sql: Vec<&str> = sql.lines().map(str::trim).collect();
    let call = between(section, "judged(sql, ", ")?")?;
    let (_, rest) = call.split_once(", ")?;
    let (settings, row) = rest.rsplit_once(", (")?;
    let settings = match settings.strip_prefix('&')? {
        literal if literal.starts_with('[') => literal.to_owned(),
        name => between(section, &format!("let {name} = "), ";")?.to_owned(),
    };
    let (owner, org) = row.split_once(", ")?;
    Some(Example {
        label,
        group,
        sql: format!("{PRELUDE}{}\n", sql.join("\n")),
        settings: quoted(&settings)
            .chunks(2)
            .filter_map(|pair| match pair {
                [name, value] => Some((name.clone(), value.clone())),
                _ => None,
            })
            .collect(),
        row: vec![
            ("id".to_owned(), "1".to_owned()),
            ("owner".to_owned(), quoted(owner).into_iter().next()?),
            (
                "org".to_owned(),
                org.trim_end_matches(')').trim().to_owned(),
            ),
        ],
    })
}

/// The text after the first `start` up to the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, after) = text.split_once(start)?;
    after.split_once(end).map(|(inside, _)| inside)
}

/// Each double-quoted string in `text`, in order.
fn quoted(text: &str) -> Vec<String> {
    text.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{FORMS, Group, examples};

    #[test]
    fn every_documented_form_is_an_example() {
        let examples = examples();
        let sections = FORMS.lines().filter(|line| line.starts_with("## ")).count();
        assert_eq!(examples.len(), sections);
        assert!(
            examples
                .iter()
                .any(|example| example.group == Group::Residual)
        );
    }

    #[test]
    fn an_example_carries_its_first_judgement() {
        let examples = examples();
        let own = &examples[0];
        assert_eq!(own.label, "A column compared with a request setting");
        assert!(own.sql.starts_with("CREATE ROLE app;"), "{}", own.sql);
        assert!(own.sql.contains("CREATE POLICY own ON docs"), "{}", own.sql);
        assert_eq!(
            own.settings,
            [("app.user_id".to_owned(), "alice".to_owned())]
        );
        let set = examples
            .iter()
            .find(|example| example.label == "A column in a set the request carries")
            .expect("the set form is documented");
        assert_eq!(set.settings, [("app.orgs".to_owned(), "1,2".to_owned())]);
        assert_eq!(set.row[2], ("org".to_owned(), "2".to_owned()));
        let shared = examples
            .iter()
            .find(|example| example.label == "Permissive and restrictive policies")
            .expect("the combined form is documented");
        assert_eq!(
            shared.settings,
            [("app.user_id".to_owned(), "bob".to_owned())]
        );
    }
}
