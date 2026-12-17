//! What rlsish determines for each table of a schema, for one request and an
//! optional row per table.

use std::collections::BTreeMap;

use rlsish::{
    Answer, Combination, Image, Request, Residual, Rule, Statement, judge, read_rule, residual,
};
use sql_traits::prelude::*;

/// What rlsish says about one table with row security.
#[derive(Debug, Clone, PartialEq)]
pub struct TableReport {
    /// The table's name as PostgreSQL stores it, qualified outside the default schema.
    pub name: String,
    /// The table's columns as PostgreSQL stores them.
    pub columns: Vec<String>,
    /// The read rule, or why rlsish cannot give it.
    pub rule: Result<RuleReport, String>,
    /// Each statement on every column.
    pub statements: Vec<StatementReport>,
}

/// The read rule as written and as the request settles it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleReport {
    pub written: String,
    pub settled: String,
}

/// What one statement does under the request.
#[derive(Debug, Clone, PartialEq)]
pub struct StatementReport {
    pub kind: Kind,
    /// The answer on the row, absent without one.
    pub answer: Option<Result<Answer, String>>,
    /// What PostgreSQL runs where rlsish leaves the row undecided.
    pub residual: Result<ResidualView, String>,
}

/// A statement kind the demo reports on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Select,
    Insert,
    Update,
    Delete,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::Select, Self::Insert, Self::Update, Self::Delete];

    pub fn label(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }

    /// The statement of this kind reading and writing every one of `columns`.
    fn statement<'a>(self, columns: &'a [&'a str]) -> Statement<'a> {
        match self {
            Self::Select => Statement::Select { columns },
            Self::Insert => Statement::Insert { columns },
            Self::Update => Statement::Update {
                reads: columns,
                sets: columns,
            },
            Self::Delete => Statement::Delete { reads: columns },
        }
    }
}

/// A residual with each gate's row bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResidualView {
    Exempt,
    Raised(String),
    Planned(String),
    Gates {
        planning: Option<String>,
        gates: Vec<GateView>,
    },
}

/// One gate of a residual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateView {
    /// Whether the gate reads the row the statement writes.
    pub resulting: bool,
    /// Whether failing the gate aborts the statement.
    pub raises: bool,
    pub clauses: Vec<String>,
    pub combination: Combination,
    /// The row bound to `$1`, absent without one.
    pub row: Option<String>,
}

/// A row by column, a column it does not name being `NULL`.
pub type Row = BTreeMap<String, Option<String>>;

/// The report of every table with row security in `database`, for `request`
/// and the row `rows` holds for a table, by its reported name.
pub fn analyse(
    database: &ParserDB,
    deployment: &Deployment,
    request: &Request,
    rows: &BTreeMap<String, Row>,
) -> Result<Vec<TableReport>, String> {
    let mut reports = Vec::new();
    for table in database.tables() {
        if !table
            .has_row_level_security(database)
            .map_err(|error| error.to_string())?
        {
            continue;
        }
        let name = match table.stored_table_schema() {
            Some(schema) => format!("{schema}.{}", table.stored_table_name()),
            None => table.stored_table_name().into_owned(),
        };
        let columns: Vec<String> = table
            .columns(database)
            .map_err(|error| error.to_string())?
            .map(|column| column.stored_column_name().into_owned())
            .collect();
        let read: Vec<&str> = columns.iter().map(String::as_str).collect();
        let image: Option<Image> = rows.get(&name).map(|row| {
            columns
                .iter()
                .map(|column| (column.clone(), row.get(column).cloned().flatten()))
                .collect()
        });
        let rule = read_rule(database, table, &read, &request.role)
            .and_then(|rule| {
                let settled = rule.settled(database, deployment, table, request)?;
                Ok(RuleReport {
                    written: spelled(&rule),
                    settled: spelled(&settled),
                })
            })
            .map_err(|error| error.to_string());
        let statements = Kind::ALL
            .into_iter()
            .map(|kind| {
                let statement = kind.statement(&read);
                let answer = image.as_ref().map(|image| {
                    let (existing, resulting) = match kind {
                        Kind::Select | Kind::Delete => (Some(image), None),
                        Kind::Insert => (None, Some(image)),
                        Kind::Update => (Some(image), Some(image)),
                    };
                    judge(
                        database, deployment, table, statement, request, existing, resulting,
                    )
                    .map_err(|error| error.to_string())
                });
                let residual = residual(database, table, statement, &request.role)
                    .and_then(|residual| bound(database, table, residual, image.as_ref()))
                    .map_err(|error| error.to_string());
                StatementReport {
                    kind,
                    answer,
                    residual,
                }
            })
            .collect();
        reports.push(TableReport {
            name,
            columns,
            rule,
            statements,
        });
    }
    Ok(reports)
}

/// `residual` with `image` bound to each gate.
fn bound(
    database: &ParserDB,
    table: &<ParserDB as DatabaseLike>::Table,
    residual: Residual,
    image: Option<&Image>,
) -> Result<ResidualView, rlsish::Error> {
    Ok(match residual {
        Residual::Exempt => ResidualView::Exempt,
        Residual::Raised(code) => ResidualView::Raised(code),
        Residual::Planned(planning) => ResidualView::Planned(planning),
        Residual::Gates { planning, gates } => {
            let row = image
                .map(|image| rlsish::ResidualGate::row(database, table, image))
                .transpose()?;
            ResidualView::Gates {
                planning,
                gates: gates
                    .into_iter()
                    .map(|gate| GateView {
                        resulting: gate.resulting,
                        raises: gate.raises,
                        clauses: gate.clauses,
                        combination: gate.combination,
                        row: row.clone(),
                    })
                    .collect(),
            }
        }
    })
}

/// `rule` as one line.
fn spelled(rule: &Rule) -> String {
    match rule {
        Rule::Exempt => "every row, no policy applies".to_owned(),
        Rule::Raised(code) => format!("PostgreSQL raises {code}"),
        Rule::Condition(condition) => condition.to_string(),
    }
}

/// `answer` as a word.
pub fn answer_label(answer: &Answer) -> String {
    match answer {
        Answer::Allowed => "allowed".to_owned(),
        Answer::Filtered => "filtered".to_owned(),
        Answer::Raised(code) => format!("raises {code}"),
        Answer::Undecided => "left to PostgreSQL".to_owned(),
        Answer::PlanDependent(answers) => format!(
            "plan dependent: {}",
            answers
                .iter()
                .map(answer_label)
                .collect::<Vec<_>>()
                .join(" or ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rlsish::{Answer, Request};
    use sql_traits::prelude::*;
    use sqlparser::dialect::PostgreSqlDialect;

    use super::{Kind, ResidualView, analyse};
    use crate::{examples::examples, settings::Settings};

    /// The report of the example labelled `label`, on its own row and request.
    fn report(label: &str) -> Vec<super::TableReport> {
        let example = examples()
            .into_iter()
            .find(|example| example.label == label)
            .expect("the form is documented");
        let database =
            ParserDB::parse(&PostgreSqlDialect {}, &example.sql).expect("the example parses");
        let built = Settings::default().deployment().expect("the defaults read");
        let request = Request {
            role: "app".into(),
            settings: example.settings.into_iter().collect(),
        };
        let row = example
            .row
            .into_iter()
            .map(|(column, value)| (column, Some(value)))
            .collect();
        analyse(
            &database,
            &built.deployment,
            &request,
            &BTreeMap::from([("docs".to_owned(), row)]),
        )
        .expect("the schema answers")
    }

    #[test]
    fn a_form_answered_from_the_row_is_judged() {
        let [docs] = &report("A column compared with a request setting")[..] else {
            panic!("one table with row security");
        };
        assert_eq!(docs.columns, ["id", "owner", "org"]);
        let select = &docs.statements[0];
        assert_eq!(select.kind, Kind::Select);
        assert_eq!(select.answer, Some(Ok(Answer::Allowed)));
    }

    #[test]
    fn the_settled_rule_replaces_the_clauses_the_request_alone_answers() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
            CREATE TABLE docs (id int, owner text);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs USING (current_setting('app.user_id', true) = 'root' OR owner = current_setting('app.user_id', true));",
        )
        .expect("the schema parses");
        let built = Settings::default().deployment().expect("the defaults read");
        let request = Request {
            role: "app".into(),
            settings: BTreeMap::from([("app.user_id".to_owned(), "alice".to_owned())]),
        };
        let [docs] = &analyse(&database, &built.deployment, &request, &BTreeMap::new())
            .expect("the schema answers")[..]
        else {
            panic!("one table with row security");
        };
        let rule = docs.rule.as_ref().expect("the rule");
        assert!(rule.written.contains("'root'"), "{}", rule.written);
        assert!(!rule.settled.contains("'root'"), "{}", rule.settled);
        assert!(rule.settled.contains("owner"), "{}", rule.settled);
    }

    #[test]
    fn a_form_left_to_postgresql_hands_back_its_bound_residual() {
        let [docs] = &report("Another table")[..] else {
            panic!("one table with row security");
        };
        let select = &docs.statements[0];
        assert_eq!(select.answer, Some(Ok(Answer::Undecided)));
        let Ok(ResidualView::Gates { gates, .. }) = &select.residual else {
            panic!("the read is gated: {:?}", select.residual);
        };
        assert!(
            gates[0].clauses[0].contains("members"),
            "{:?}",
            gates[0].clauses
        );
        assert_eq!(gates[0].row.as_deref(), Some("(\"1\",\"alice\",\"1\")"));
    }

    #[test]
    fn a_missing_privilege_answers_each_statement() {
        let [docs] = &report("A missing privilege")[..] else {
            panic!("one table with row security");
        };
        for statement in &docs.statements {
            assert_eq!(
                statement.answer,
                Some(Ok(Answer::Raised("42501".into()))),
                "{}",
                statement.kind.label()
            );
        }
    }
}
