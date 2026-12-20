use alloc::{
    borrow::{Cow, ToOwned},
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::ops::ControlFlow;

use sql_traits::{
    prelude::*,
    utils::{
        identifier_resolution::stored_identifier,
        walk::{walk_expressions, walk_expressions_mut, walk_relations, walk_relations_mut},
    },
};
use sqlparser::ast::{BinaryOperator, DataType, Expr, Ident, ObjectName, ObjectNamePart};

use crate::{
    Answer, Error, Image, Statement,
    judge::{INFINITE_RECURSION, INSUFFICIENT_PRIVILEGE, parts, quote_identifier, read_columns},
    reads::target,
};

/// The columns PostgreSQL gives every table besides its own.
const SYSTEM_COLUMNS: [&str; 6] = ["tableoid", "xmin", "cmin", "xmax", "cmax", "ctid"];

/// One gate as statements PostgreSQL runs as the acting role, with the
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
    /// The leaves PostgreSQL may evaluate apart, under the `AND` and `OR` of
    /// a filtering gate's policies, or the whole predicate of a gate that
    /// raises, each a `SELECT` of one boolean, `false` where the leaf is
    /// `NULL`, the row bound to `$1` as [`ResidualGate::row`] spells it.
    pub clauses: Vec<String>,
    /// How the gate's answer follows from its clauses.
    pub combination: Combination,
}

/// How a gate's answer follows from the answers of its clauses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Combination {
    /// The clause at this position of [`ResidualGate::clauses`].
    Clause(usize),
    /// Every part passes.
    All(Vec<Combination>),
    /// Some part passes.
    Any(Vec<Combination>),
}

impl Combination {
    /// Whether the combination passes once its clauses answered `answers`,
    /// a clause that raised counting as `raised`.
    fn passes(&self, answers: &[Result<bool, String>], raised: bool) -> bool {
        match self {
            Self::Clause(position) => answers[*position].as_ref().map_or(raised, |pass| *pass),
            Self::All(parts) => parts.iter().all(|part| part.passes(answers, raised)),
            Self::Any(parts) => parts.iter().any(|part| part.passes(answers, raised)),
        }
    }

    /// The combination of `expression`, its leaves under `AND` and `OR`
    /// pushed onto `leaves`.
    fn of(expression: &Expr, leaves: &mut Vec<String>) -> Self {
        match expression {
            Expr::Nested(inner) => Self::of(inner, leaves),
            Expr::BinaryOp {
                left,
                op: op @ (BinaryOperator::And | BinaryOperator::Or),
                right,
            } => Self::joined(
                *op == BinaryOperator::And,
                [Self::of(left, leaves), Self::of(right, leaves)],
            ),
            leaf => {
                leaves.push(leaf.to_string());
                Self::Clause(leaves.len() - 1)
            }
        }
    }

    /// `parts` under `AND` when `all`, else under `OR`, nested parts of the
    /// same kind flattened and a sole part standing alone.
    fn joined(all: bool, parts: impl IntoIterator<Item = Self>) -> Self {
        let mut flat = Vec::new();
        for part in parts {
            match part {
                Self::All(inner) if all => flat.extend(inner),
                Self::Any(inner) if !all => flat.extend(inner),
                other => flat.push(other),
            }
        }
        match (flat.len(), all) {
            (1, _) => flat.pop().unwrap_or(Self::All(Vec::new())),
            (_, true) => Self::All(flat),
            (_, false) => Self::Any(flat),
        }
    }
}

/// What PostgreSQL answers for a statement's policies.
///
/// Each statement runs as the acting role with the request's settings set,
/// behind a savepoint of its own, since a statement that raises answers its
/// SQLSTATE.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Residual {
    /// No policy applies.
    Exempt,
    /// PostgreSQL refuses the statement with this SQLSTATE.
    Raised(String),
    /// PostgreSQL refuses the statement for a role that lacks its privileges,
    /// with the SQLSTATE this `EXPLAIN` of it raises, that of a value its
    /// planner computes before the privilege check or else `42501`.
    Planned(String),
    /// These gates, the filtering ones first.
    Gates {
        /// `EXPLAIN` of the statement, which raises where PostgreSQL's
        /// planning does, absent for a statement that scans no row.
        planning: Option<String>,
        /// The gates.
        gates: Vec<ResidualGate>,
    },
}

impl Residual {
    /// The answer once PostgreSQL ran the statements, `planned` being what
    /// the planning statement answered, `Ok` where there is none, and
    /// `clauses` what each clause of each gate answered in order, whether it
    /// passed or the SQLSTATE it raised.
    ///
    /// # Panics
    ///
    /// Panics when `clauses` answers fewer gates or clauses than
    /// [`Residual::Gates`] holds.
    #[must_use]
    pub fn answer(
        &self,
        planned: Result<(), String>,
        clauses: &[Vec<Result<bool, String>>],
    ) -> Answer {
        match (self, planned) {
            (Self::Exempt, _) => Answer::Allowed,
            (Self::Raised(sqlstate), _) => Answer::Raised(sqlstate.clone()),
            (Self::Planned(_), Ok(())) => Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
            (Self::Planned(_) | Self::Gates { .. }, Err(sqlstate)) => Answer::Raised(sqlstate),
            (Self::Gates { gates, .. }, Ok(())) => gated(gates, clauses),
        }
    }
}

/// The answer once PostgreSQL answered each clause of `gates` in order, as
/// [`Residual::answer`] takes them.
///
/// The scan evaluates the leaves of the filtering gates on each row in an
/// order its plan picks, an index scan on one arm of an `OR` skipping the
/// other arm's leaves on every row it does not return. A leaf that raised
/// may so go unevaluated wherever the other leaves settle the row. A leaf
/// that reads no column runs on each row too, never once ahead of the scan
/// as such a clause of a `WHERE` does. The gates that raise run in order on
/// each row the scan keeps.
pub(crate) fn gated(
    gates: &[ResidualGate],
    clauses: &[impl AsRef<[Result<bool, String>]>],
) -> Answer {
    assert_eq!(gates.len(), clauses.len(), "every gate needs its clauses");
    let (mut may_pass, mut may_fail) = (true, false);
    let mut raised: Vec<&String> = Vec::new();
    for (gate, answers) in gates.iter().zip(clauses) {
        let answers = answers.as_ref();
        assert_eq!(
            gate.clauses.len(),
            answers.len(),
            "every clause needs its answer"
        );
        if !gate.raises {
            may_pass &= gate.combination.passes(answers, true);
            may_fail |= !gate.combination.passes(answers, false);
            raised.extend(answers.iter().filter_map(|answer| answer.as_ref().err()));
        }
    }
    let mut possible: Vec<Answer> = raised
        .into_iter()
        .map(|sqlstate| Answer::Raised(sqlstate.clone()))
        .collect();
    // Where the raised leaves decide the row, the scan must evaluate one.
    if !(may_pass && may_fail) || possible.is_empty() {
        if may_fail {
            possible.push(Answer::Filtered);
        } else {
            possible.push(checked(gates, clauses));
        }
    }
    possible.sort_unstable_by(|one, other| rank(one).cmp(&rank(other)));
    possible.dedup();
    match possible.len() {
        1 => possible.pop().unwrap_or(Answer::Allowed),
        _ => Answer::PlanDependent(possible),
    }
}

/// What the gates that raise answer, run in order on a row the scan keeps.
fn checked(gates: &[ResidualGate], clauses: &[impl AsRef<[Result<bool, String>]>]) -> Answer {
    for (_, answers) in gates.iter().zip(clauses).filter(|(gate, _)| gate.raises) {
        for answer in answers.as_ref() {
            match answer {
                Ok(true) => {}
                Ok(false) => return Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
                Err(sqlstate) => return Answer::Raised(sqlstate.clone()),
            }
        }
    }
    Answer::Allowed
}

/// Where `answer` sits in [`Answer::PlanDependent`]'s order.
fn rank(answer: &Answer) -> (u8, Option<&str>) {
    match answer {
        Answer::Allowed => (0, None),
        Answer::Filtered => (1, None),
        Answer::Raised(sqlstate) => (2, Some(sqlstate)),
        Answer::Undecided | Answer::PlanDependent(_) => (3, None),
    }
}

impl ResidualGate {
    /// `image` as the statement of a gate reading it binds it to `$1`, the
    /// row `written` leaves behind, or the existing row where `written` is
    /// absent.
    ///
    /// A gate reading the resulting row fills each column an insert omits
    /// from its default and then computes each generated column, as
    /// PostgreSQL does on write, so `image` need carry neither.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingColumn`] when `image` lacks a column of `table`
    /// the gate reads from it.
    pub fn row<DB: DatabaseLike>(
        database: &DB,
        table: &DB::Table,
        image: &Image,
        written: Option<Statement<'_>>,
    ) -> Result<String, Error> {
        let given = written
            .map(|statement| given(database, table, statement))
            .transpose()?
            .flatten();
        image.composite(table.columns(database)?.map(|column| {
            let name = column.stored_column_name();
            let bound = written.is_none()
                || (column.generation_expression().is_none()
                    && given
                        .as_ref()
                        .is_none_or(|given| given.contains(name.as_ref())));
            bound.then_some(name)
        }))
    }
}

/// The stored names of the columns the insert `statement` gives a value,
/// absent for any other statement.
fn given<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
) -> Result<Option<BTreeSet<String>>, Error> {
    let Statement::Insert { columns } = statement else {
        return Ok(None);
    };
    columns
        .iter()
        .map(|name| {
            table
                .column(name, database, IdentifierCase::AsWritten)?
                .map(|column| column.stored_column_name().into_owned())
                .ok_or_else(|| Error::UnknownColumn((*name).into()))
        })
        .collect::<Result<_, _>>()
        .map(Some)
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
    rendered(database, table, statement, role, |predicate, row, alias| {
        Ok(format!(
            "SELECT COALESCE(({predicate}), false) FROM {row} AS {alias}"
        ))
    })
}

/// The policies `statement` on `table` runs when `role` acts, each clause's
/// statement rendered by `render` from its predicate, the row it reads as a
/// `FROM` item and the alias the predicate reads the row's columns under.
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
    let privileged = statement.privileged(database, table, role)?;
    let gates = match table.row_security(statement.row_statement(), role, database)? {
        RowSecurity::Exempt(_) if privileged => return Ok(Residual::Exempt),
        RowSecurity::Exempt(_) => return Ok(Residual::Raised(INSUFFICIENT_PRIVILEGE.into())),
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
    let planning = planning(statement, &relation);
    if !privileged {
        return Ok(planning.map_or_else(
            || Residual::Raised(INSUFFICIENT_PRIVILEGE.into()),
            Residual::Planned,
        ));
    }
    for term in gates
        .iter()
        .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
    {
        if let Some(schema) = unusable_schema(database, term.expression().expression(), role)? {
            return Err(Error::UnusableSchema(schema));
        }
    }
    let bound = format!("(SELECT (CAST($1 AS {relation})).*)");
    let resulting_terms = || {
        gates
            .iter()
            .filter(|gate| gate.row() != RowVersion::Existing)
            .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
    };
    let computed = if resulting_terms().next().is_some() {
        let read = || {
            resulting_terms().try_fold(BTreeSet::new(), |mut read, term| {
                read.extend(read_columns::<DB>(table, term.expression().expression())?);
                Some(read)
            })
        };
        let filling = Filling {
            role,
            relation: &relation,
            alias: &name,
        };
        computed(database, table, statement, &filling, read, &bound)?
    } else {
        None
    };
    let mut residual = Vec::with_capacity(gates.len());
    for gate in &gates {
        let raises = gate.failure() == GateFailure::Raise;
        let qualified_terms = |terms: &[GateTerm<'_, _>]| {
            terms
                .iter()
                .map(|term| qualified(database, term.expression().expression()))
                .collect::<Result<Vec<_>, _>>()
        };
        let permissive = qualified_terms(gate.permissive())?;
        let restrictive = qualified_terms(gate.restrictive())?;
        let (split, combination) = if raises {
            (
                vec![parts(permissive.iter(), restrictive.iter()).join(" AND ")],
                Combination::Clause(0),
            )
        } else {
            leaves(&permissive, &restrictive)
        };
        let resulting = gate.row() != RowVersion::Existing;
        let row = match &computed {
            Some(computed) if resulting => computed,
            _ => &bound,
        };
        let mut clauses = Vec::with_capacity(split.len());
        for clause in split {
            clauses.push(render(clause, row, &name)?);
        }
        residual.push(ResidualGate {
            resulting,
            raises,
            clauses,
            combination,
        });
    }
    residual.sort_by_key(|gate| gate.raises);
    Ok(Residual::Gates {
        planning,
        gates: residual,
    })
}

/// How the gates on the resulting row read it, as the acting `role`, a row
/// of `relation` under `alias`.
struct Filling<'f, Role> {
    role: &'f Role,
    relation: &'f str,
    alias: &'f str,
}

impl<Role> Filling<'_, Role> {
    /// `source` read under the alias as `relation`'s row of `values`, each
    /// cast to its column's type as PostgreSQL casts a written value.
    fn row(&self, values: &[String], source: &str) -> String {
        format!(
            "(SELECT (CAST(ROW({}) AS {})).* FROM {source} AS {})",
            values.join(", "),
            self.relation,
            self.alias
        )
    }
}

/// The resulting row as the gates of `statement` read it, `bound` with each
/// column an insert omits filled from its default and then each generated
/// column computed from the others, as PostgreSQL fills them on write,
/// absent where nothing is filled.
///
/// A column the insert leaves to a sequence stays `NULL` where no gate reads
/// it, `reads` giving the columns the gates read, absent where they may read
/// the whole row.
///
/// # Errors
///
/// Returns [`Error::SequenceDrawn`] when a gate reads a column the insert
/// leaves to a sequence, [`Error::UnusableSchema`] when a default or a
/// generation expression names a schema the role holds no `USAGE` on, and
/// an [`Error`] where [`qualified`] does.
fn computed<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    filling: &Filling<'_, DB::Role>,
    reads: impl Fn() -> Option<BTreeSet<String>>,
    bound: &str,
) -> Result<Option<String>, Error> {
    let given = given(database, table, statement)?;
    let expressed = |expression: &Expr| {
        if let Some(schema) = unusable_schema(database, expression, filling.role)? {
            return Err(Error::UnusableSchema(schema));
        }
        Ok(qualified(database, expression)?.to_string())
    };
    let mut read = Option::<Option<BTreeSet<String>>>::None;
    let (mut with_defaults, mut with_generated) = (Vec::new(), Vec::new());
    let (mut defaults, mut generates) = (false, false);
    for column in table.columns(database)? {
        let stored = column.stored_column_name();
        let kept = format!("{}.{}", filling.alias, quote_identifier(&stored));
        if let Some(expression) = column.generation_expression() {
            generates = true;
            with_defaults.push(kept);
            with_generated.push(expressed(expression)?);
            continue;
        }
        with_generated.push(kept.clone());
        if given
            .as_ref()
            .is_none_or(|given| given.contains(stored.as_ref()))
        {
            with_defaults.push(kept);
        } else if column.identity_generation(database).is_some()
            || column.drawn_sequences(database).next().is_some()
        {
            if read
                .get_or_insert_with(&reads)
                .as_ref()
                .is_none_or(|read| read.contains(stored.as_ref()))
            {
                return Err(Error::SequenceDrawn(stored.into_owned()));
            }
            with_defaults.push(kept);
        } else if let Some(expression) = column.default_expression() {
            defaults = true;
            with_defaults.push(expressed(expression)?);
        } else {
            with_defaults.push(kept);
        }
    }
    let mut row = bound.to_owned();
    if defaults {
        row = filling.row(&with_defaults, &row);
    }
    if generates {
        row = filling.row(&with_generated, &row);
    }
    Ok((defaults || generates).then_some(row))
}

/// `EXPLAIN` of `statement` on `relation`, absent for one that scans no row.
fn planning(statement: Statement<'_>, relation: &str) -> Option<String> {
    let returning = |reads: &[&str]| {
        if reads.is_empty() {
            String::new()
        } else {
            format!(" RETURNING {}", reads.join(", "))
        }
    };
    match statement {
        Statement::Select { columns } => Some(format!(
            "EXPLAIN SELECT {} FROM {relation}",
            columns.join(", ")
        )),
        Statement::SelectLocking { columns } => Some(format!(
            "EXPLAIN SELECT {} FROM {relation} FOR UPDATE",
            columns.join(", ")
        )),
        Statement::Insert { .. } => None,
        Statement::Update { reads, sets } => (!sets.is_empty()).then(|| {
            let sets: Vec<String> = sets.iter().map(|set| format!("{set} = DEFAULT")).collect();
            format!(
                "EXPLAIN UPDATE {relation} SET {}{}",
                sets.join(", "),
                returning(reads)
            )
        }),
        Statement::Delete { reads } => Some(format!(
            "EXPLAIN DELETE FROM {relation}{}",
            returning(reads)
        )),
    }
}

/// The leaves of a filtering gate's `permissive` and `restrictive` policies,
/// the permissive ones under `OR` and the restrictive ones under `AND` onto
/// them, with how they combine.
fn leaves(permissive: &[Expr], restrictive: &[Expr]) -> (Vec<String>, Combination) {
    let mut leaves = Vec::new();
    let permissive = permissive
        .iter()
        .map(|term| Combination::of(term, &mut leaves))
        .collect::<Vec<_>>();
    let permissive = if permissive.is_empty() {
        leaves.push("false".into());
        Combination::Clause(0)
    } else {
        Combination::joined(false, permissive)
    };
    let restrictive = restrictive
        .iter()
        .map(|term| Combination::of(term, &mut leaves))
        .collect::<Vec<_>>();
    let combination = Combination::joined(true, core::iter::once(permissive).chain(restrictive));
    (leaves, combination)
}

/// `expression` with each relation it reads and each function outside
/// `pg_catalog` it calls named by the schema the stored policy reached it
/// in, so the residual reads them under any `search_path`.
///
/// # Errors
///
/// Returns [`Error::SystemColumn`] when `expression` reads a system column,
/// and an [`Error`] when a name cannot be resolved.
fn qualified<DB: DatabaseLike>(database: &DB, expression: &Expr) -> Result<Expr, Error> {
    let mut expression = expression.clone();
    let mut failure = None;
    let _ = walk_relations_mut(&mut expression, |name| {
        match relation_schema(database, name) {
            Ok(Some(schema)) => qualify(name, schema),
            Ok(None) => {}
            Err(error) => {
                failure = Some(error);
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    });
    if let Some(error) = failure {
        return Err(error);
    }
    let _ = walk_expressions_mut(&mut expression, |expression| {
        let read = match &*expression {
            Expr::Identifier(column) => Some(column),
            Expr::CompoundIdentifier(parts) => parts.last(),
            _ => None,
        };
        if let Some(column) = read {
            let stored = stored_identifier(&column.value, column.quote_style.is_some());
            if SYSTEM_COLUMNS.contains(&stored.as_ref()) {
                failure = Some(Error::SystemColumn(stored.into_owned()));
                return ControlFlow::Break(());
            }
        }
        if let Expr::Function(call) = expression {
            match function_schema(database, call) {
                Ok(Some(schema)) => qualify(&mut call.name, schema),
                Ok(None) => {}
                Err(error) => {
                    failure = Some(error);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    });
    failure.map_or(Ok(expression), Err)
}

/// `name` prefixed by the stored `schema`.
fn qualify(name: &mut ObjectName, schema: String) {
    name.0.insert(
        0,
        ObjectNamePart::Identifier(Ident::with_quote('"', schema)),
    );
}

/// The stored schema of the relation the unqualified `name` reaches, absent
/// for a qualified name, one reaching nothing, and one in the default
/// schema.
fn relation_schema<DB: DatabaseLike>(
    database: &DB,
    name: &ObjectName,
) -> Result<Option<String>, Error> {
    let Some(name) = target(name).filter(|name| name.schema().is_none()) else {
        return Ok(None);
    };
    Ok(
        match database.resolve_target_relation(name, IdentifierCase::AsWritten)? {
            Some(Relation::Table(table) | Relation::ForeignTable(table)) => {
                table.stored_table_schema().map(Cow::into_owned)
            }
            Some(Relation::View(view)) => view_schema(view),
            Some(Relation::MaterializedView(view)) => view_schema(view),
            Some(Relation::Sequence(sequence)) => {
                sequence.stored_sequence_schema().map(Cow::into_owned)
            }
            None => None,
        },
    )
}

/// The stored schema of `view`, absent for one in the default schema.
fn view_schema(view: &impl ViewLike) -> Option<String> {
    view.view_schema()
        .map(|schema| stored_identifier(schema, view.view_schema_is_quoted()).into_owned())
}

/// The stored schema every function the unqualified `call` reaches lives
/// in, absent for a qualified call, one reaching a builtin, and one whose
/// functions share no schema.
fn function_schema<DB: DatabaseLike>(
    database: &DB,
    call: &sqlparser::ast::Function,
) -> Result<Option<String>, Error> {
    if call.name.0.len() != 1 {
        return Ok(None);
    }
    let mut schema = None;
    for function in database.functions_reached_by(call, IdentifierCase::AsWritten)? {
        let name = function.target_name();
        let reached = name
            .schema()
            .map(|reached| stored_identifier(reached, name.schema_is_quoted()));
        if function.origin(database) == CatalogOrigin::Builtin {
            return Ok(None);
        }
        let Some(reached) = reached else {
            return Ok(None);
        };
        match &schema {
            None => schema = Some(reached.into_owned()),
            Some(found) if *found == reached => {}
            Some(_) => return Ok(None),
        }
    }
    Ok(schema)
}

/// The first schema outside `pg_catalog` holding an object `expression`
/// names, a called function, a read relation or a type cast to, on which
/// `role` holds no `USAGE`.
fn unusable_schema<DB: DatabaseLike>(
    database: &DB,
    expression: &Expr,
    role: &DB::Role,
) -> Result<Option<String>, Error> {
    let refused = |schema: Option<Cow<'_, str>>| {
        let schema = schema.unwrap_or(Cow::Borrowed("public"));
        let usable = schema.eq_ignore_ascii_case("pg_catalog")
            || database
                .schema(&schema)
                .is_none_or(|found| found.has_usage(role, database));
        (!usable).then(|| schema.into_owned())
    };
    let named = walk_expressions(expression, |expression| {
        let refusal = match expression {
            Expr::Function(call) => {
                match database.functions_reached_by(call, IdentifierCase::AsWritten) {
                    Err(error) => return ControlFlow::Break(Err(error.into())),
                    Ok(mut reached) => reached.find_map(|function| {
                        if function.origin(database) == CatalogOrigin::Builtin {
                            return None;
                        }
                        let name = function.target_name();
                        refused(
                            name.schema()
                                .map(|schema| stored_identifier(schema, name.schema_is_quoted())),
                        )
                    }),
                }
            }
            Expr::Cast {
                data_type: DataType::Custom(name, _),
                ..
            } => target(name).and_then(|name| {
                name.schema().and_then(|schema| {
                    refused(Some(stored_identifier(schema, name.schema_is_quoted())))
                })
            }),
            _ => None,
        };
        refusal.map_or(ControlFlow::Continue(()), |schema| {
            ControlFlow::Break(Ok(schema))
        })
    });
    if let ControlFlow::Break(found) = named {
        return found.map(Some);
    }
    let read = walk_relations(expression, |name| {
        let Some(name) = target(name) else {
            return ControlFlow::Continue(());
        };
        let schema = match database.resolve_target_relation(name, IdentifierCase::AsWritten) {
            Err(error) => return ControlFlow::Break(Err(error.into())),
            Ok(Some(Relation::Table(table) | Relation::ForeignTable(table))) => {
                refused(table.stored_table_schema())
            }
            Ok(Some(Relation::View(view))) => refused(
                view.view_schema()
                    .map(|schema| stored_identifier(schema, view.view_schema_is_quoted())),
            ),
            Ok(_) => None,
        };
        schema.map_or(ControlFlow::Continue(()), |schema| {
            ControlFlow::Break(Ok(schema))
        })
    });
    match read {
        ControlFlow::Break(found) => found.map(Some),
        ControlFlow::Continue(()) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;

    #[test]
    fn a_gate_names_its_relation_and_row_as_postgresql_stores_them() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
            CREATE SCHEMA Crm;
            CREATE TABLE Crm.Docs (Id INT PRIMARY KEY, OwnerId TEXT);
            GRANT SELECT ON Crm.Docs TO app;
            ALTER TABLE Crm.Docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON Crm.Docs USING (OwnerId = current_user);",
        )
        .expect("the schema parses");
        let docs = database.tables().next().expect("the table exists");
        let Residual::Gates { planning, gates } = residual(
            &database,
            docs,
            Statement::Select { columns: &["Id"] },
            "app",
        )
        .expect("the residual") else {
            panic!("the policy gates the read");
        };
        assert_eq!(
            planning.as_deref(),
            Some("EXPLAIN SELECT Id FROM \"crm\".\"docs\"")
        );
        let [gate] = &gates[..] else {
            panic!("one gate in {gates:?}");
        };
        let [clause] = &gate.clauses[..] else {
            panic!("one clause in {gate:?}");
        };
        assert!(
            clause.ends_with("FROM (SELECT (CAST($1 AS \"crm\".\"docs\")).*) AS \"docs\""),
            "{clause}"
        );
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("ownerid".into(), Some("app".into())),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            ResidualGate::row(&database, docs, &row, None).expect("the row binds"),
            "(\"1\",\"app\")"
        );
    }

    #[test]
    fn only_the_resulting_row_leaves_its_generated_columns_to_the_gate() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE notes (
                id INT PRIMARY KEY,
                title TEXT,
                shout TEXT GENERATED ALWAYS AS (upper(title)) STORED,
                body TEXT
            );",
        )
        .expect("the schema parses");
        let notes = database.tables().next().expect("the table exists");
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("title".into(), Some("x".into())),
            ("body".into(), None),
        ]
        .into_iter()
        .collect();
        let update = Statement::Update {
            reads: &["id"],
            sets: &["title"],
        };
        assert_eq!(
            ResidualGate::row(&database, notes, &row, Some(update)).expect("the row binds"),
            "(\"1\",\"x\",,)"
        );
        assert!(matches!(
            ResidualGate::row(&database, notes, &row, None),
            Err(Error::MissingColumn(column)) if column == "shout"
        ));
    }

    /// `tickets`, whose `id` an insert omitting it leaves to a sequence,
    /// written by `app` under `check`.
    fn tickets(check: &str) -> ParserDB {
        ParserDB::parse(
            &PostgreSqlDialect {},
            &format!(
                "CREATE ROLE app;
                CREATE TABLE tickets (
                    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    owner TEXT DEFAULT current_user,
                    body TEXT
                );
                GRANT INSERT ON tickets TO app;
                ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
                CREATE POLICY own ON tickets FOR INSERT WITH CHECK ({check});"
            ),
        )
        .expect("the schema parses")
    }

    #[test]
    fn an_inserted_row_binds_only_the_columns_the_insert_gives() {
        let database = tickets("true");
        let table = database.tables().next().expect("the table exists");
        let insert = Statement::Insert { columns: &["body"] };
        let row: Image = [("body".into(), Some("kept".into()))].into_iter().collect();
        assert_eq!(
            ResidualGate::row(&database, table, &row, Some(insert)).expect("the row binds"),
            "(,,\"kept\")"
        );
        assert!(matches!(
            ResidualGate::row(&database, table, &Image::default(), Some(insert)),
            Err(Error::MissingColumn(column)) if column == "body"
        ));
    }

    #[test]
    fn a_gate_reading_a_column_the_insert_leaves_to_a_sequence_is_refused() {
        let insert = |check: &str, columns: &[&str]| {
            let database = tickets(check);
            let table = database.tables().next().expect("the table exists");
            residual(&database, table, Statement::Insert { columns }, "app").map(|_| ())
        };
        for check in ["id > 0", "tickets IS NOT NULL"] {
            assert!(
                matches!(
                    insert(check, &["body"]),
                    Err(Error::SequenceDrawn(column)) if column == "id"
                ),
                "{check}"
            );
            assert!(insert(check, &["id", "body"]).is_ok(), "{check}");
        }
        assert!(insert("owner = current_user", &["body"]).is_ok());
    }

    #[test]
    fn a_residual_naming_a_schema_the_role_cannot_use_is_refused() {
        let schema = |grant: &str, policy: &str| {
            ParserDB::parse(
                &PostgreSqlDialect {},
                &format!(
                    "CREATE ROLE app;
                CREATE SCHEMA auth;
                CREATE FUNCTION auth.uid() RETURNS TEXT LANGUAGE sql STABLE
                    AS 'SELECT current_setting(''app.user_id'', true)';
                CREATE TABLE auth.members (user_id TEXT);
                CREATE TABLE profiles (id INT PRIMARY KEY, user_id TEXT);
                GRANT SELECT ON profiles, auth.members TO app;
                {grant}
                ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
                CREATE POLICY own ON profiles USING ({policy});"
                ),
            )
            .expect("the schema parses")
        };
        for policy in [
            "user_id = auth.uid()",
            "EXISTS (SELECT 1 FROM auth.members m WHERE m.user_id = profiles.user_id)",
        ] {
            let answer = |database: &ParserDB| {
                let profiles = database
                    .tables()
                    .find(|table| table.table_name() == "profiles")
                    .expect("the table exists");
                residual(
                    database,
                    profiles,
                    Statement::Select { columns: &["id"] },
                    "app",
                )
            };
            assert!(
                matches!(
                    answer(&schema("", policy)),
                    Err(Error::UnusableSchema(schema)) if schema == "auth"
                ),
                "{policy}"
            );
            assert!(
                matches!(
                    answer(&schema("GRANT USAGE ON SCHEMA auth TO app;", policy)),
                    Ok(Residual::Gates { .. })
                ),
                "{policy}"
            );
        }
    }

    #[test]
    fn a_residual_names_what_the_policy_reached_under_the_creation_search_path() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
            CREATE SCHEMA crm;
            SET search_path = crm;
            CREATE TABLE docs (id TEXT PRIMARY KEY, owner TEXT);
            CREATE TABLE members (doc TEXT, member TEXT);
            CREATE FUNCTION shared(doc TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE
                AS 'SELECT true';
            GRANT USAGE ON SCHEMA crm TO app;
            GRANT SELECT, INSERT ON docs, members TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs
                USING (EXISTS (SELECT 1 FROM members m WHERE m.doc = docs.id) OR shared(id))
                WITH CHECK (owner IN (SELECT member FROM members));",
        )
        .expect("the schema parses");
        let docs = database.tables().next().expect("the table exists");
        let read = residual(
            &database,
            docs,
            Statement::Select { columns: &["id"] },
            "app",
        )
        .expect("the residual");
        assert_eq!(
            split(&read).0,
            [
                "EXISTS (SELECT 1 FROM \"crm\".members m WHERE m.doc = docs.id)",
                "\"crm\".shared(id)"
            ]
        );
        let Residual::Gates { gates, .. } = residual(
            &database,
            docs,
            Statement::Insert { columns: &["id"] },
            "app",
        )
        .expect("the residual") else {
            panic!("the policy gates the write");
        };
        let [gate] = &gates[..] else {
            panic!("one gate in {gates:?}");
        };
        assert!(
            gate.clauses[0].contains("(SELECT member FROM \"crm\".members)"),
            "{gate:?}"
        );
    }

    #[test]
    fn a_residual_reading_a_system_column_is_refused() {
        assert!(matches!(
            residual_of_docs("CREATE POLICY own ON docs USING (ctid IN ('(0,1)'));", "app"),
            Err(Error::SystemColumn(column)) if column == "ctid"
        ));
    }

    /// The residual of reading `docs`, gated by `policies`, as `role`.
    fn docs(policies: &str, role: &str) -> Residual {
        residual_of_docs(policies, role).expect("the residual")
    }

    /// The residual of reading `docs`, gated by `policies`, as `role`, or
    /// why rlsish refuses it.
    fn residual_of_docs(policies: &str, role: &str) -> Result<Residual, Error> {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            &format!(
                "CREATE ROLE app;
            CREATE ROLE auditor;
            CREATE TABLE docs (id TEXT PRIMARY KEY, owner TEXT);
            CREATE TABLE members (doc TEXT, member TEXT);
            GRANT SELECT ON docs, members TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            {policies}"
            ),
        )
        .expect("the schema parses");
        let docs = database
            .tables()
            .find(|table| table.table_name() == "docs")
            .expect("the table exists");
        residual(
            &database,
            docs,
            Statement::Select { columns: &["id"] },
            role,
        )
    }

    /// Each leaf of the residual's one gate, as its text, and how they
    /// combine.
    fn split(residual: &Residual) -> (Vec<&str>, &Combination) {
        let Residual::Gates { gates, .. } = residual else {
            panic!("the policies gate the read in {residual:?}");
        };
        let [gate] = &gates[..] else {
            panic!("one gate in {gates:?}");
        };
        let leaves = gate
            .clauses
            .iter()
            .map(|clause| {
                clause
                    .strip_prefix("SELECT COALESCE((")
                    .and_then(|rest| rest.split_once("), false) FROM"))
                    .map_or(clause.as_str(), |(predicate, _)| predicate)
            })
            .collect();
        (leaves, &gate.combination)
    }

    #[test]
    fn a_gate_splits_into_the_leaves_postgresql_may_scan_with() {
        use Combination::{All, Any, Clause};
        assert_eq!(
            split(&docs(
                "CREATE POLICY own ON docs USING (
                    (SELECT current_setting('app.x', true)) IS NULL AND owner = current_user
                    AND EXISTS (SELECT 1 FROM members m WHERE m.doc = docs.id));
                CREATE POLICY open ON docs AS RESTRICTIVE USING (current_user = 'app');",
                "app",
            )),
            (
                vec![
                    "(SELECT current_setting('app.x', true)) IS NULL",
                    "owner = current_user",
                    "EXISTS (SELECT 1 FROM members m WHERE m.doc = docs.id)",
                    "current_user = 'app'",
                ],
                &All(vec![Clause(0), Clause(1), Clause(2), Clause(3)])
            )
        );
        assert_eq!(
            split(&docs(
                "CREATE POLICY own ON docs USING (owner = current_user);
                CREATE POLICY shared ON docs USING (current_user = 'app');",
                "app",
            )),
            (
                vec!["owner = current_user", "current_user = 'app'"],
                &Any(vec![Clause(0), Clause(1)])
            )
        );
        assert_eq!(
            split(&docs(
                "CREATE POLICY own ON docs USING (
                    owner = current_user OR (id <> 'a' AND NOT (owner = 'x' OR id = 'b')));",
                "app",
            )),
            (
                vec![
                    "owner = current_user",
                    "id <> 'a'",
                    "NOT (owner = 'x' OR id = 'b')"
                ],
                &Any(vec![Clause(0), All(vec![Clause(1), Clause(2)])])
            )
        );
    }

    #[test]
    fn a_role_without_the_privilege_is_answered_by_planning() {
        assert_eq!(
            docs(
                "CREATE POLICY own ON docs USING (id = current_setting('app.x'));",
                "auditor"
            ),
            Residual::Planned("EXPLAIN SELECT id FROM \"docs\"".into())
        );
    }

    #[test]
    fn leaves_combine_in_the_order_a_plan_may_pick() {
        use Combination::{All, Any, Clause};
        let residual = |combination: Combination, count: usize| Residual::Gates {
            planning: None,
            gates: vec![ResidualGate {
                resulting: false,
                raises: false,
                clauses: vec![String::new(); count],
                combination,
            }],
        };
        let both = || All(vec![Clause(0), Clause(1)]);
        let either = || Any(vec![Clause(0), Clause(1)]);
        let raised = |sqlstate: &str| Err::<bool, String>(sqlstate.into());
        // A leaf reading no column runs on each row like the others.
        assert_eq!(
            residual(both(), 2).answer(Ok(()), &[vec![Ok(false), raised("22P02")]]),
            Answer::PlanDependent(vec![Answer::Filtered, Answer::Raised("22P02".into())])
        );
        assert_eq!(
            residual(both(), 2).answer(Ok(()), &[vec![raised("42704"), raised("22P02")]]),
            Answer::PlanDependent(vec![
                Answer::Raised("22P02".into()),
                Answer::Raised("42704".into())
            ])
        );
        assert_eq!(
            residual(both(), 2).answer(Ok(()), &[vec![Ok(true), raised("42704")]]),
            Answer::Raised("42704".into())
        );
        // An index scan on one arm of an `OR` skips the leaves of the other
        // arm on every row it does not return.
        assert_eq!(
            residual(Any(vec![Clause(0), All(vec![Clause(1), Clause(2)])]), 3)
                .answer(Ok(()), &[vec![Ok(false), Ok(false), raised("22P02")]]),
            Answer::PlanDependent(vec![Answer::Filtered, Answer::Raised("22P02".into())])
        );
        assert_eq!(
            residual(either(), 2).answer(Ok(()), &[vec![Ok(true), raised("22P02")]]),
            Answer::PlanDependent(vec![Answer::Allowed, Answer::Raised("22P02".into())])
        );
        assert_eq!(
            residual(either(), 2).answer(Ok(()), &[vec![Ok(false), raised("22P02")]]),
            Answer::Raised("22P02".into())
        );
        assert_eq!(
            residual(Clause(0), 1).answer(Err("42704".into()), &[vec![Ok(true)]]),
            Answer::Raised("42704".into())
        );
        assert_eq!(
            residual(both(), 2).answer(Ok(()), &[vec![Ok(true), Ok(true)]]),
            Answer::Allowed
        );
    }
}
