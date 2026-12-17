//! rlsish web demo. Answers PostgreSQL row-level security for one row per
//! table, and shows the SQL rlsish leaves to PostgreSQL, entirely client-side
//! in WebAssembly.

mod analysis;
mod examples;
mod mascot;
mod settings;

use std::collections::BTreeMap;

use dioxus::prelude::*;
use dioxus_code::{Code, CodeTheme, Language as CodeLanguage, SourceCode, Theme};
use dioxus_code_editor::{CodeEditor, Language};
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::fa_brands_icons::FaGithub;
use dioxus_free_icons::icons::fa_solid_icons::{
    FaChevronLeft, FaChevronRight, FaCode, FaDatabase, FaHeart, FaIdBadge, FaRotateLeft, FaServer,
    FaSliders, FaTable, FaTriangleExclamation, FaUserShield, FaXmark,
};
use rlsish::{Answer, Combination, Request};
use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use crate::analysis::{
    GateView, ResidualView, Row, StatementReport, TableReport, analyse, answer_label,
};
use crate::examples::{Example, Group, examples};
use crate::mascot::Mascot;
use crate::settings::Settings;

const REPO_URL: &str = "https://github.com/connetto-rs/rlsish";
const SPONSOR_URL: &str = "https://github.com/sponsors/LucaCappelletti94";
const PG_RLS_URL: &str = "https://www.postgresql.org/docs/current/ddl-rowsecurity.html";

fn main() {
    dioxus::launch(App);
}

/// Syntax theme following the OS light or dark preference through CSS alone.
fn code_theme() -> CodeTheme {
    CodeTheme::system(Theme::GITHUB_LIGHT, Theme::GITHUB_DARK)
}

/// The request settings an example loads, every declared one it does not
/// name left unset.
fn example_values(example: &Example) -> BTreeMap<String, Option<String>> {
    example
        .settings
        .iter()
        .map(|(name, value)| (name.clone(), Some(value.clone())))
        .collect()
}

/// The rows an example loads, its `docs` row alone.
fn example_rows(example: &Example) -> BTreeMap<String, Row> {
    BTreeMap::from([(
        "docs".to_owned(),
        example
            .row
            .iter()
            .map(|(column, value)| (column.clone(), Some(value.clone())))
            .collect(),
    )])
}

/// Everything the output shows, or why the inputs do not read.
#[derive(Clone, PartialEq)]
struct Outcome {
    reports: Vec<TableReport>,
}

#[component]
fn App() -> Element {
    let forms = use_hook(examples);
    let first = forms[0].clone();
    let mut sql = use_signal(|| first.sql.clone());
    let mut settings = use_signal(Settings::default);
    let mut role = use_signal(|| "app".to_owned());
    let mut values = use_signal(|| example_values(&first));
    let mut rows = use_signal(|| example_rows(&first));
    let mut active_example = use_signal::<Option<usize>>(|| Some(0));
    let mut settings_open = use_signal(|| false);
    let mut sql_open = use_signal(|| true);

    let built = use_memo(move || settings.read().deployment());
    let outcome = use_memo(move || {
        let database = ParserDB::parse(&PostgreSqlDialect {}, &sql.read())
            .map_err(|error| format!("reading the schema: {error}"))?;
        let built = built.read();
        let built = built.as_ref().map_err(Clone::clone)?;
        let request = Request {
            role: role.read().clone(),
            settings: values
                .read()
                .iter()
                .filter(|(name, _)| built.settings.contains(name))
                .filter_map(|(name, value)| Some((name.clone(), value.clone()?)))
                .collect(),
        };
        analyse(&database, &built.deployment, &request, &rows.read())
            .map(|reports| Outcome { reports })
    });
    // A failing edit keeps the last good output on screen, with the error beside it.
    let mut last_good = use_signal::<Option<Outcome>>(|| None);
    use_effect(move || {
        if let Ok(outcome) = &*outcome.read() {
            last_good.set(Some(outcome.clone()));
        }
    });
    let error = outcome.read().as_ref().err().cloned();
    let (acting_roles, declared) = match &*built.read() {
        Ok(built) => (built.acting_roles.clone(), built.settings.clone()),
        Err(_) => (Vec::new(), Vec::new()),
    };
    let pick = {
        let forms = forms.clone();
        move |index: usize| {
            let example = &forms[index];
            sql.set(example.sql.clone());
            settings.set(Settings::default());
            role.set("app".to_owned());
            values.set(example_values(example));
            rows.set(example_rows(example));
            active_example.set(Some(index));
        }
    };

    rsx! {
        main { class: "app",
            header { class: "topbar",
                div { class: "brand",
                    Mascot {}
                    h1 { "rlsish" }
                }
                p { class: "tagline",
                    "A no-std Rust crate that answers "
                    a { href: PG_RLS_URL, target: "_blank", rel: "noopener", "PostgreSQL row-level security" }
                    " for one row where the row settles it, and hands back the SQL PostgreSQL answers the rest with, in your browser."
                }
                nav { class: "topbar-actions", aria_label: "Project resources",
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Deployment settings",
                        "aria-label": "Deployment settings",
                        "aria-expanded": settings_open().to_string(),
                        "aria-controls": "settings",
                        onclick: move |_| settings_open.toggle(),
                        Icon { width: 15, height: 15, icon: FaSliders }
                    }
                    a {
                        class: "icon-link",
                        href: REPO_URL,
                        target: "_blank",
                        rel: "noopener",
                        title: "GitHub repository. Opens in a new tab.",
                        "aria-label": "GitHub repository. Opens in a new tab.",
                        Icon { width: 15, height: 15, icon: FaGithub }
                    }
                    a {
                        class: "icon-link heartbtn",
                        href: SPONSOR_URL,
                        target: "_blank",
                        rel: "noopener",
                        title: "Support this project. Opens in a new tab.",
                        "aria-label": "Support this project. Opens in a new tab.",
                        Icon { width: 15, height: 15, icon: FaHeart }
                    }
                }
            }
            if settings_open() {
                div { class: "backdrop", onclick: move |_| settings_open.set(false) }
            }
            SettingsPanel { settings, open: settings_open, error: built.read().as_ref().err().cloned() }
            div { class: if sql_open() { "workspace" } else { "workspace sql-hidden" },
                section { id: "sql-pane", class: "pane input", aria_label: "Schema and request",
                    div { class: "pane-section",
                        span { class: "field-label", "Answered from the row" }
                        div { class: "pills",
                            for (index, example) in forms.iter().enumerate().filter(|(_, example)| example.group == Group::Settled) {
                                button {
                                    r#type: "button",
                                    class: if active_example() == Some(index) { "pill active" } else { "pill" },
                                    onclick: {
                                        let mut pick = pick.clone();
                                        move |_| pick(index)
                                    },
                                    "{example.label}"
                                }
                            }
                        }
                        span { class: "field-label", "Left to PostgreSQL" }
                        div { class: "pills",
                            for (index, example) in forms.iter().enumerate().filter(|(_, example)| example.group == Group::Residual) {
                                button {
                                    r#type: "button",
                                    class: if active_example() == Some(index) { "pill active" } else { "pill" },
                                    onclick: {
                                        let mut pick = pick.clone();
                                        move |_| pick(index)
                                    },
                                    "{example.label}"
                                }
                            }
                        }
                    }
                    div { class: "editor-box",
                        CodeEditor {
                            value: sql(),
                            language: Language::Sql,
                            theme: code_theme(),
                            line_numbers: true,
                            spellcheck: false,
                            placeholder: "Paste roles, tables, grants and CREATE POLICY statements here".to_string(),
                            aria_label: "Schema SQL".to_string(),
                            class: "editor".to_string(),
                            oninput: move |value| {
                                active_example.set(None);
                                sql.set(value);
                            },
                        }
                    }
                    if let Some(error) = error {
                        div { class: "parse-error", role: "alert",
                            Icon { width: 14, height: 14, icon: FaTriangleExclamation }
                            span { "{error}" }
                        }
                    }
                    RequestPanel { role, values, acting_roles, declared }
                }
                button {
                    r#type: "button",
                    class: "divider",
                    title: if sql_open() { "Hide the schema" } else { "Show the schema" },
                    "aria-label": if sql_open() { "Hide the schema" } else { "Show the schema" },
                    "aria-expanded": sql_open().to_string(),
                    "aria-controls": "sql-pane",
                    onclick: move |_| sql_open.toggle(),
                    if sql_open() {
                        Icon { width: 10, height: 10, icon: FaChevronLeft }
                    } else {
                        Icon { width: 10, height: 10, icon: FaChevronRight }
                    }
                }
                section { class: "pane output", aria_label: "What rlsish answers",
                    match last_good.read().clone() {
                        Some(outcome) if outcome.reports.is_empty() => rsx! {
                            p { class: "output-empty", "No table of the schema has row-level security enabled." }
                        },
                        Some(outcome) => rsx! {
                            for report in outcome.reports {
                                TableCard { report, rows }
                            }
                        },
                        None => rsx! {
                            p { class: "output-empty", "Paste a schema with policies, or pick a form, to see what rlsish answers." }
                        },
                    }
                }
            }
        }
    }
}

/// The acting role and the value of each declared request setting.
#[component]
fn RequestPanel(
    role: Signal<String>,
    values: Signal<BTreeMap<String, Option<String>>>,
    acting_roles: Vec<String>,
    declared: Vec<String>,
) -> Element {
    let mut role = role;
    rsx! {
        div { class: "pane-section request",
            span { class: "choice-title",
                Icon { width: 12, height: 12, icon: FaUserShield }
                "Request"
            }
            label { class: "request-field",
                span { "Acting role" }
                select {
                    value: "{role}",
                    onchange: move |event| role.set(event.value()),
                    for acting in acting_roles {
                        option { value: "{acting}", selected: *role.read() == acting, "{acting}" }
                    }
                }
            }
            for name in declared {
                SettingInput { name, values }
            }
        }
    }
}

/// One request setting's value, or unset.
#[component]
fn SettingInput(name: String, values: Signal<BTreeMap<String, Option<String>>>) -> Element {
    let mut values = values;
    let value = values.read().get(&name).cloned().flatten();
    let set = value.is_some();
    let toggled = name.clone();
    let edited = name.clone();
    rsx! {
        div { class: "request-field",
            code { "{name}" }
            input {
                r#type: "text",
                spellcheck: false,
                disabled: !set,
                placeholder: "unset",
                value: value.unwrap_or_default(),
                oninput: move |event| {
                    values.write().insert(edited.clone(), Some(event.value()));
                },
            }
            label { class: "unset-toggle",
                input {
                    r#type: "checkbox",
                    checked: !set,
                    onchange: move |event| {
                        let value = if event.checked() { None } else { Some(String::new()) };
                        values.write().insert(toggled.clone(), value);
                    },
                }
                "unset"
            }
        }
    }
}

/// What rlsish says about one table, with the row it judges.
#[component]
fn TableCard(report: TableReport, rows: Signal<BTreeMap<String, Row>>) -> Element {
    let mut rows = rows;
    let has_row = rows.read().contains_key(&report.name);
    let toggled = report.name.clone();
    let columns = report.columns.clone();
    rsx! {
        article { class: "table-card",
            h2 { class: "table-name",
                Icon { width: 13, height: 13, icon: FaTable }
                code { "{report.name}" }
            }
            div { class: "row-editor",
                label { class: "row-toggle",
                    input {
                        r#type: "checkbox",
                        checked: has_row,
                        onchange: move |event| {
                            if event.checked() {
                                rows.write().insert(toggled.clone(), Row::new());
                            } else {
                                rows.write().remove(&toggled);
                            }
                        },
                    }
                    "Judge a row"
                }
                if has_row {
                    div { class: "row-grid",
                        for column in columns {
                            ColumnInput { table: report.name.clone(), column, rows }
                        }
                    }
                }
            }
            div { class: "pane-section",
                span { class: "choice-title",
                    Icon { width: 12, height: 12, icon: FaIdBadge }
                    "Read rule"
                }
                match &report.rule {
                    Ok(rule) => rsx! {
                        span { class: "field-help", "As the policies compose it" }
                        Sql { text: rule.written.clone() }
                        if rule.settled == rule.written {
                            span { class: "field-help", "The request alone settles no clause of it." }
                        } else {
                            span { class: "field-help", "With what the request alone settles replaced by its value" }
                            Sql { text: rule.settled.clone() }
                        }
                    },
                    Err(error) => rsx! { p { class: "refusal", "{error}" } },
                }
            }
            for statement in report.statements.clone() {
                StatementRow { statement }
            }
        }
    }
}

/// One column of a table's row, or `NULL`.
#[component]
fn ColumnInput(table: String, column: String, rows: Signal<BTreeMap<String, Row>>) -> Element {
    let mut rows = rows;
    let value = rows
        .read()
        .get(&table)
        .and_then(|row| row.get(&column).cloned())
        .flatten();
    let null = value.is_none();
    let (edited_table, edited_column) = (table.clone(), column.clone());
    rsx! {
        label { class: "column-field",
            code { "{column}" }
            input {
                r#type: "text",
                spellcheck: false,
                disabled: null,
                placeholder: "NULL",
                value: value.unwrap_or_default(),
                oninput: move |event| {
                    if let Some(row) = rows.write().get_mut(&edited_table) {
                        row.insert(edited_column.clone(), Some(event.value()));
                    }
                },
            }
            label { class: "unset-toggle",
                input {
                    r#type: "checkbox",
                    checked: null,
                    onchange: move |event| {
                        let value = if event.checked() { None } else { Some(String::new()) };
                        if let Some(row) = rows.write().get_mut(&table) {
                            row.insert(column.clone(), value);
                        }
                    },
                }
                "NULL"
            }
        }
    }
}

/// CSS class of an answer's badge.
fn answer_class(answer: &Answer) -> &'static str {
    match answer {
        Answer::Allowed => "answer allowed",
        Answer::Filtered => "answer filtered",
        Answer::Raised(_) => "answer raised",
        Answer::Undecided | Answer::PlanDependent(_) => "answer undecided",
    }
}

/// One statement's answer and residual.
#[component]
fn StatementRow(statement: StatementReport) -> Element {
    rsx! {
        details { class: "statement",
            summary {
                span { class: "statement-kind", "{statement.kind.label()}" }
                match &statement.answer {
                    Some(Ok(answer)) => rsx! { span { class: answer_class(answer), "{answer_label(answer)}" } },
                    Some(Err(error)) => rsx! { span { class: "answer raised", "{error}" } },
                    None => rsx! { span { class: "answer none", "no row" } },
                }
            }
            match &statement.residual {
                Ok(ResidualView::Exempt) => rsx! { p { class: "field-help", "No policy applies, so PostgreSQL has nothing to evaluate." } },
                Ok(ResidualView::Raised(code)) => rsx! { p { class: "field-help", "PostgreSQL refuses the statement with {code}." } },
                Ok(ResidualView::Planned(planning)) => rsx! {
                    p { class: "field-help", "The role lacks the privilege. PostgreSQL answers with the SQLSTATE this plan raises." }
                    Sql { text: planning.clone() }
                },
                Ok(ResidualView::Gates { planning, gates }) => rsx! {
                    div { class: "residual",
                        span { class: "choice-title",
                            Icon { width: 12, height: 12, icon: FaServer }
                            "Residual SQL"
                        }
                        if let Some(planning) = planning {
                            span { class: "field-help", "Planning, which raises where PostgreSQL's planner does" }
                            Sql { text: planning.clone() }
                        }
                        for (index, gate) in gates.iter().enumerate() {
                            Gate { index, gate: gate.clone() }
                        }
                    }
                },
                Err(error) => rsx! { p { class: "refusal", "{error}" } },
            }
        }
    }
}

/// `combination` as clause numbers under `AND` and `OR`.
fn spell(combination: &Combination) -> String {
    let joined = |parts: &[Combination], operator: &str| {
        parts
            .iter()
            .map(|part| match part {
                Combination::Clause(_) => spell(part),
                _ => format!("({})", spell(part)),
            })
            .collect::<Vec<_>>()
            .join(operator)
    };
    match combination {
        Combination::Clause(position) => format!("{}", position + 1),
        Combination::All(parts) => joined(parts, " AND "),
        Combination::Any(parts) => joined(parts, " OR "),
    }
}

/// One gate of a residual.
#[component]
fn Gate(index: usize, gate: GateView) -> Element {
    let reads = if gate.resulting {
        "the written row"
    } else {
        "the existing row"
    };
    let fails = if gate.raises {
        "raises"
    } else {
        "filters the row"
    };
    let (subject, verb) = match gate.combination {
        Combination::Clause(_) => ("clause", "passes"),
        _ => ("clauses", "pass"),
    };
    rsx! {
        div { class: "gate",
            span { class: "field-help",
                "Gate {index + 1} reads {reads} and {fails} when it fails. It passes when {subject} "
                code { "{spell(&gate.combination)}" }
                " {verb}."
            }
            if let Some(row) = &gate.row {
                span { class: "field-help", "$1 = " code { "{row}" } }
            }
            for (position, clause) in gate.clauses.iter().enumerate() {
                div { class: "clause",
                    span { class: "clause-number", "{position + 1}" }
                    Sql { text: clause.clone() }
                }
            }
        }
    }
}

/// `text` highlighted as SQL.
#[component]
fn Sql(text: String) -> Element {
    rsx! {
        div { class: "sql",
            Code { src: SourceCode::new(CodeLanguage::Sql, text), theme: code_theme() }
        }
    }
}

/// The deployment sidebar, sliding in from the right while `open`.
#[component]
fn SettingsPanel(settings: Signal<Settings>, open: Signal<bool>, error: Option<String>) -> Element {
    let mut settings = settings;
    let mut open = open;
    let customised = *settings.read() != Settings::default();
    let current = settings.read().clone();
    rsx! {
        aside {
            id: "settings",
            class: if open() { "sidebar open" } else { "sidebar" },
            aria_label: "Deployment settings",
            onkeydown: move |event| {
                if event.key() == Key::Escape {
                    open.set(false);
                }
            },
            div { class: "sidebar-head",
                h2 { "Deployment" }
                div { class: "actions",
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Restore the default deployment",
                        "aria-label": "Restore the default deployment",
                        disabled: !customised,
                        onclick: move |_| settings.set(Settings::default()),
                        Icon { width: 13, height: 13, icon: FaRotateLeft }
                    }
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Close the settings",
                        "aria-label": "Close the settings",
                        onclick: move |_| open.set(false),
                        Icon { width: 14, height: 14, icon: FaXmark }
                    }
                }
            }
            label { class: "setting",
                span { class: "choice-title",
                    Icon { width: 12, height: 12, icon: FaDatabase }
                    "Login role"
                }
                input {
                    r#type: "text",
                    spellcheck: false,
                    value: "{current.login_role}",
                    oninput: move |event| settings.write().login_role = event.value(),
                }
                span { class: "field-help", "The role the application connects as." }
            }
            label { class: "setting",
                span { class: "choice-title",
                    Icon { width: 12, height: 12, icon: FaUserShield }
                    "Acting roles"
                }
                input {
                    r#type: "text",
                    spellcheck: false,
                    value: "{current.acting_roles}",
                    oninput: move |event| settings.write().acting_roles = event.value(),
                }
                span { class: "field-help", "The roles a request may switch to, separated by commas." }
            }
            div { class: "setting",
                span { class: "choice-title",
                    Icon { width: 12, height: 12, icon: FaCode }
                    "Request settings"
                }
                CodeEditor {
                    value: current.settings.clone(),
                    language: Language::Json,
                    theme: code_theme(),
                    spellcheck: false,
                    placeholder: "[]".to_string(),
                    aria_label: "Request settings".to_string(),
                    class: "editor".to_string(),
                    oninput: move |value| settings.write().settings = value,
                }
                p { class: "field-help",
                    "The "
                    code { "current_setting" }
                    " keys a request sets. A "
                    code { "value" }
                    " is "
                    code { "{{\"caller\": type}}" }
                    " for the caller's identity, "
                    code { "{{\"scalar\": type}}" }
                    " for one value, or "
                    code { "{{\"set\": {{\"element\": type, \"packing\": {{\"delimited\": \",\"}}}}}}" }
                    " for a list. A JSON setting lists "
                    code { "fields" }
                    ", each a "
                    code { "path" }
                    " and a "
                    code { "value" }
                    ". "
                    code { "presence" }
                    " is "
                    code { "always" }
                    " or "
                    code { "may_be_unset" }
                    "."
                }
            }
            if let Some(error) = error {
                div { class: "parse-error", role: "alert",
                    Icon { width: 14, height: 14, icon: FaTriangleExclamation }
                    span { "{error}" }
                }
            }
        }
    }
}
