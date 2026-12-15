use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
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
        walk::{walk_expressions, walk_expressions_mut},
    },
};
use sqlparser::{
    ast::{Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, IsNullSyntax, Value},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::{Error, Image, Request};

pub(crate) const INSUFFICIENT_PRIVILEGE: &str = "42501";
pub(crate) const INFINITE_RECURSION: &str = "42P17";

/// A statement on one row of a table, with the columns it reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Statement<'a> {
    /// `SELECT` of `columns`.
    Select {
        /// The columns read.
        columns: &'a [&'a str],
    },
    /// `SELECT ... FOR UPDATE` of `columns`, or another locking read.
    SelectLocking {
        /// The columns read.
        columns: &'a [&'a str],
    },
    /// `INSERT` of `columns`.
    Insert {
        /// The columns given a value.
        columns: &'a [&'a str],
    },
    /// `UPDATE` setting `sets` and reading `reads` in `WHERE`, `SET` or `RETURNING`.
    Update {
        /// The columns read.
        reads: &'a [&'a str],
        /// The columns set.
        sets: &'a [&'a str],
    },
    /// `DELETE` reading `reads` in `WHERE` or `RETURNING`.
    Delete {
        /// The columns read.
        reads: &'a [&'a str],
    },
}

impl Statement<'_> {
    pub(crate) fn row_statement(self) -> RowStatement {
        match self {
            Self::Select { .. } => RowStatement::Select,
            Self::SelectLocking { .. } => RowStatement::SelectLocking,
            Self::Insert { .. } => RowStatement::Insert { returning: false },
            Self::Update { reads, .. } => RowStatement::Update {
                reads: !reads.is_empty(),
            },
            Self::Delete { reads } => RowStatement::Delete {
                reads: !reads.is_empty(),
            },
        }
    }

    /// Whether `role` holds every privilege the statement needs on `table`.
    pub(crate) fn privileged<DB: DatabaseLike>(
        self,
        database: &DB,
        table: &DB::Table,
        role: &DB::Role,
    ) -> Result<bool, Error> {
        let held = table.privileges(role, database)?;
        let all = |privilege: &ColumnPrivilege<&DB::Column>, columns: &[&str]| {
            columns.iter().try_fold(true, |all, name| {
                let column = table
                    .column(name, database, IdentifierCase::AsWritten)?
                    .ok_or_else(|| Error::UnknownColumn((*name).into()))?;
                Ok::<_, Error>(all && privilege.on_column(column))
            })
        };
        // Naming no column needs the privilege on some column, as PostgreSQL checks it.
        let named = |privilege: &ColumnPrivilege<&DB::Column>, columns: &[&str]| {
            if columns.is_empty() {
                Ok(privilege.on_any_column())
            } else {
                all(privilege, columns)
            }
        };
        Ok(match self {
            Self::Select { columns } => named(&held.select, columns)?,
            Self::SelectLocking { columns } => {
                named(&held.select, columns)? && held.update.on_any_column()
            }
            Self::Insert { columns } => named(&held.insert, columns)?,
            Self::Update { reads, sets } => all(&held.select, reads)? && named(&held.update, sets)?,
            Self::Delete { reads } => held.delete && all(&held.select, reads)?,
        })
    }
}

/// What a statement does to one row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Answer {
    /// The read returns the row, or the write changes it.
    Allowed,
    /// The read leaves the row out, or the write leaves it alone.
    Filtered,
    /// The statement aborts with this SQLSTATE.
    Raised(String),
    /// The row alone does not settle a policy, so PostgreSQL answers through
    /// [`residual`](crate::residual).
    Undecided,
    /// PostgreSQL gives one of these answers, the order its plan evaluates
    /// the policies' clauses in picking which. They are `Allowed` first,
    /// then `Filtered`, then each `Raised` by SQLSTATE.
    PlanDependent(Vec<Answer>),
}

impl Answer {
    /// Whether PostgreSQL may answer `answer` where rlsish answers `self`.
    #[must_use]
    pub fn admits(&self, answer: &Self) -> bool {
        match self {
            Self::PlanDependent(answers) => answers.contains(answer),
            own => own == answer,
        }
    }
}

/// What `statement` on `table` does when `request` runs it, on one row.
///
/// Prepares a [`Judge`] and asks it once, so a caller judging many requests
/// of one role prepares the [`Judge`] itself, and a caller judging many rows
/// for one request prepares its [`Judge::request`].
///
/// # Errors
///
/// Returns an [`Error`] where [`Judge::new`], [`Judge::request`] or
/// [`RequestJudge::answer`] does.
pub fn judge<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    statement: Statement<'_>,
    request: &Request,
    existing: Option<&Image>,
    resulting: Option<&Image>,
) -> Result<Answer, Error> {
    Judge::new(database, deployment, table, statement, &request.role)?
        .request(request)?
        .answer(existing, resulting)
}

/// What `statement` on one table does to a row when one role runs it, read
/// from the schema once and answered for each row and request.
pub struct Judge<'db, DB: DatabaseLike> {
    database: &'db DB,
    deployment: &'db Deployment,
    table: &'db DB::Table,
    role: String,
    prepared: Prepared,
}

/// What the schema alone settles about a statement for one role.
enum Prepared {
    /// The same answer for every row and request.
    Settled(Answer),
    /// Gates to evaluate on each row.
    Gated {
        /// The values PostgreSQL's planner computes, absent where rlsish
        /// cannot list them.
        planned: Option<Vec<Expr>>,
        /// Whether the role holds the privileges the statement needs.
        privileged: bool,
        gates: Vec<Gate>,
        /// The stored names of the columns the gates read, absent where a
        /// gate may read the whole row.
        read: Option<BTreeSet<String>>,
    },
}

/// One gate, its policies composed and parsed.
struct Gate {
    failure: GateFailure,
    row: RowVersion,
    /// The policies, reading the prepared role where they read the acting
    /// role and the deployment's login role where they read the login role.
    predicate: Expr,
}

impl<'db, DB: DatabaseLike> Judge<'db, DB> {
    /// The judge of `statement` on `table` when `role` runs it.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the schema cannot answer or the role is not
    /// declared.
    pub fn new(
        database: &'db DB,
        deployment: &'db Deployment,
        table: &'db DB::Table,
        statement: Statement<'_>,
        role: &str,
    ) -> Result<Self, Error> {
        let declared = database
            .role(role)
            .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
        let privileged = statement.privileged(database, table, declared)?;
        let prepared = match table.row_security(statement.row_statement(), declared, database)? {
            RowSecurity::Exempt(_) if privileged => Prepared::Settled(Answer::Allowed),
            RowSecurity::Exempt(_) => {
                Prepared::Settled(Answer::Raised(INSUFFICIENT_PRIVILEGE.into()))
            }
            RowSecurity::InfiniteRecursion { .. } => {
                Prepared::Settled(Answer::Raised(INFINITE_RECURSION.into()))
            }
            RowSecurity::Gated(gates) => {
                let gates: Vec<Gate> = gates
                    .iter()
                    .map(|gate| {
                        Ok(Gate {
                            failure: gate.failure(),
                            row: gate.row(),
                            predicate: substituted(parse(&predicate(gate))?, role, deployment),
                        })
                    })
                    .collect::<Result<_, Error>>()?;
                let read = gates.iter().try_fold(BTreeSet::new(), |mut read, gate| {
                    read.append(&mut read_columns::<DB>(table, &gate.predicate)?);
                    Some(read)
                });
                Prepared::Gated {
                    planned: planned(database, deployment, table, statement, role),
                    privileged,
                    gates,
                    read,
                }
            }
        };
        Ok(Self {
            database,
            deployment,
            table,
            role: role.into(),
            prepared,
        })
    }

    /// The judge asked by `request`, which settles once what does not depend
    /// on the row. PostgreSQL's steps settle in its order, recursive policies
    /// before the values its planner computes and both before privileges, so
    /// a value the planner computes that may raise leaves every row
    /// [`Answer::Undecided`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnpreparedRole`] when `request` acts as another role
    /// than the judge was prepared for.
    pub fn request<'j>(&'j self, request: &'j Request) -> Result<RequestJudge<'j, 'db, DB>, Error> {
        if request.role != self.role {
            return Err(Error::UnpreparedRole {
                prepared: self.role.clone(),
                requested: request.role.clone(),
            });
        }
        let asked = match &self.prepared {
            Prepared::Settled(answer) => Asked::Settled(answer),
            Prepared::Gated { planned, .. }
                if self.planning_may_raise(planned.as_deref(), request) =>
            {
                Asked::PlanningMayRaise
            }
            Prepared::Gated {
                privileged: false, ..
            } => Asked::Unprivileged,
            Prepared::Gated { gates, read, .. } => Asked::Gated(Gated {
                gates,
                read: read.as_ref(),
                settings: setting_pins(request)?,
            }),
        };
        Ok(RequestJudge {
            judge: self,
            #[cfg(any(test, feature = "parity"))]
            request,
            asked,
        })
    }

    /// Whether a value of `planned`, which PostgreSQL's planner computes,
    /// may raise under `request`, as it does where rlsish cannot list or
    /// evaluate those values.
    fn planning_may_raise(&self, planned: Option<&[Expr]>, request: &Request) -> bool {
        planned.is_none_or(|values| {
            values
                .iter()
                .any(|value| may_raise(self.database, self.deployment, self.table, value, request))
        })
    }
}

/// What a [`Judge`] answers for one request, on each row it is handed.
pub struct RequestJudge<'j, 'db, DB: DatabaseLike> {
    judge: &'j Judge<'db, DB>,
    #[cfg(any(test, feature = "parity"))]
    request: &'j Request,
    asked: Asked<'j>,
}

/// What a request settles before any row.
enum Asked<'j> {
    /// The same answer for every row and request.
    Settled(&'j Answer),
    /// A value the planner computes may raise, so PostgreSQL answers.
    PlanningMayRaise,
    /// The role lacks a privilege the statement needs.
    Unprivileged,
    /// Gates to evaluate on each row.
    Gated(Gated<'j>),
}

/// The gates a request evaluates on each row, with what it pins of every row.
struct Gated<'j> {
    gates: &'j [Gate],
    /// The stored names of the columns the gates read, every column where
    /// absent.
    read: Option<&'j BTreeSet<String>>,
    /// What the request sets, as [`setting_pins`] spells it.
    settings: Vec<Expr>,
}

impl<'db, DB: DatabaseLike> RequestJudge<'_, 'db, DB> {
    /// What the statement does to one row.
    ///
    /// `existing` is the row before the statement, which reads, updates and
    /// deletes judge, and `resulting` the row it writes, which inserts and
    /// updates judge. A policy settles when the row and the request alone fix
    /// its value, its subqueries and the helpers the evaluator does not see
    /// through leaving it [`Answer::Undecided`].
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the schema cannot answer or a gate reads a
    /// row version not supplied.
    pub fn answer(
        &self,
        existing: Option<&Image>,
        resulting: Option<&Image>,
    ) -> Result<Answer, Error> {
        let gated = match &self.asked {
            Asked::Settled(answer) => return Ok((*answer).clone()),
            Asked::PlanningMayRaise => return Ok(Answer::Undecided),
            Asked::Unprivileged => return Ok(Answer::Raised(INSUFFICIENT_PRIVILEGE.into())),
            Asked::Gated(gated) => gated,
        };
        let memo = TruthMemo::new();
        for failure in [GateFailure::Filter, GateFailure::Raise] {
            let truths = self.truths(gated, failure, existing, resulting, &memo)?;
            let calm = truths
                .iter()
                .all(|(_, truth)| truth.raising == Raising::Never);
            if calm && truths.iter().any(|(_, truth)| !truth.outcomes.truth) {
                return Ok(match failure {
                    GateFailure::Filter => Answer::Filtered,
                    GateFailure::Raise => Answer::Raised(INSUFFICIENT_PRIVILEGE.into()),
                });
            }
            if !calm
                || truths
                    .iter()
                    .any(|(_, truth)| truth.outcomes != Outcomes::TRUE)
            {
                return Ok(Answer::Undecided);
            }
        }
        Ok(Answer::Allowed)
    }

    /// The parts of the statement that leave [`RequestJudge::answer`]
    /// undecided on these rows, each spelled after why. A value the planner
    /// computes that may raise is `planned`, and otherwise each leaf under
    /// `AND`, `OR` and `NOT` of the gates that leave the answer open is
    /// `raising` where it raises on the row or may raise where its value
    /// cannot change whether the gate passes, and `open` where it may both
    /// pass and fail the gate. An answer that settles has none.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] where [`RequestJudge::answer`] does.
    #[cfg(any(test, feature = "parity"))]
    pub(crate) fn unsettled(
        &self,
        existing: Option<&Image>,
        resulting: Option<&Image>,
    ) -> Result<Vec<String>, Error> {
        let judge = self.judge;
        let gated = match &self.asked {
            Asked::Settled(_) | Asked::Unprivileged => return Ok(Vec::new()),
            Asked::PlanningMayRaise => {
                let Prepared::Gated {
                    planned: Some(planned),
                    ..
                } = &judge.prepared
                else {
                    return Ok(alloc::vec!["planned values unlisted".into()]);
                };
                return Ok(planned
                    .iter()
                    .filter(|value| {
                        may_raise(
                            judge.database,
                            judge.deployment,
                            judge.table,
                            value,
                            self.request,
                        )
                    })
                    .map(|value| format!("planned {value}"))
                    .collect());
            }
            Asked::Gated(gated) => gated,
        };
        let memo = TruthMemo::new();
        for failure in [GateFailure::Filter, GateFailure::Raise] {
            let truths = self.truths(gated, failure, existing, resulting, &memo)?;
            let calm = truths
                .iter()
                .all(|(_, truth)| truth.raising == Raising::Never);
            if calm && truths.iter().any(|(_, truth)| !truth.outcomes.truth) {
                return Ok(Vec::new());
            }
            if calm
                && truths
                    .iter()
                    .all(|(_, truth)| truth.outcomes == Outcomes::TRUE)
            {
                continue;
            }
            let mut unsettled = Vec::new();
            for (gate, whole) in &truths {
                if whole.raising == Raising::Never && whole.outcomes == Outcomes::TRUE {
                    continue;
                }
                let pins = self.column_pins(gated, image(gate, existing, resulting)?)?;
                for (leaf, negated) in leaves(&gate.predicate, false) {
                    let part = self.evaluated(gated, &leaf, &pins, &memo)?;
                    let outcomes = part.outcomes;
                    let (passes, fails) = if negated {
                        (outcomes.falsity, outcomes.truth || outcomes.null)
                    } else {
                        (outcomes.truth, outcomes.falsity || outcomes.null)
                    };
                    if part.raising == Raising::Always
                        || part.raising == Raising::Sometimes && !(passes && fails)
                    {
                        unsettled.push(format!("raising {leaf}"));
                    } else if passes && fails {
                        unsettled.push(format!("open {leaf}"));
                    }
                }
            }
            return Ok(unsettled);
        }
        Ok(Vec::new())
    }

    /// What each gate of `gated` that fails as `failure` can evaluate to on
    /// the row version it reads.
    fn truths<'g>(
        &self,
        gated: &'g Gated<'_>,
        failure: GateFailure,
        existing: Option<&Image>,
        resulting: Option<&Image>,
        memo: &TruthMemo<'db>,
    ) -> Result<Vec<(&'g Gate, ExpressionTruth)>, Error> {
        gated
            .gates
            .iter()
            .filter(|gate| gate.failure == failure)
            .map(|gate| {
                let pins = self.column_pins(gated, image(gate, existing, resulting)?)?;
                Ok((gate, self.evaluated(gated, &gate.predicate, &pins, memo)?))
            })
            .collect()
    }

    /// The values `image` holds of the columns `gated` reads, as
    /// [`column_pins`] spells them.
    fn column_pins(&self, gated: &Gated<'_>, image: &Image) -> Result<Vec<Expr>, Error> {
        column_pins(self.judge.database, self.judge.table, image, gated.read)
    }

    /// What `expression`, a part of a gate of `gated`, can evaluate to on the
    /// row whose values `columns` pins.
    fn evaluated(
        &self,
        gated: &Gated<'_>,
        expression: &Expr,
        columns: &[Expr],
        memo: &TruthMemo<'db>,
    ) -> Result<ExpressionTruth, Error> {
        let judge = self.judge;
        evaluated(
            judge.database,
            judge.deployment,
            judge.table,
            expression,
            columns,
            &gated.settings,
            Some(memo),
        )
    }
}

/// The row version `gate` reads.
fn image<'i>(
    gate: &Gate,
    existing: Option<&'i Image>,
    resulting: Option<&'i Image>,
) -> Result<&'i Image, Error> {
    match gate.row {
        RowVersion::Existing => existing.ok_or(Error::MissingImage("existing")),
        RowVersion::Inserted | RowVersion::Updated => {
            resulting.ok_or(Error::MissingImage("resulting"))
        }
    }
}

/// The leaves of `expression` under `AND`, `OR` and `NOT`, each with whether
/// an odd number of `NOT` holds it, the whole held so when `negated`.
pub(crate) fn leaves(expression: &Expr, negated: bool) -> Vec<(Expr, bool)> {
    use sqlparser::ast::{BinaryOperator, UnaryOperator};
    match expression {
        Expr::Nested(inner) => leaves(inner, negated),
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => leaves(inner, !negated),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And | BinaryOperator::Or,
            right,
        } => {
            let mut found = leaves(left, negated);
            found.extend(leaves(right, negated));
            found
        }
        leaf => alloc::vec![(leaf.clone(), negated)],
    }
}

/// The values PostgreSQL's planner computes while it plans `statement` on
/// `table` for `role` that the request decides, each once, absent where
/// rlsish cannot list them or a value no request decides may raise.
fn planned<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Option<Vec<Expr>> {
    let mut values = crate::reads::planned(database, table, statement, role).ok()?;
    values.sort_unstable();
    values.dedup();
    let (constant, requested): (Vec<Expr>, Vec<Expr>) = values.into_iter().partition(|value| {
        walk_expressions(value, |value| match value {
            Expr::Function(_) => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        })
        .is_continue()
    });
    // A value calling no function reads nothing of the session, so any
    // request of the role answers it alike.
    let any = Request {
        role: role.into(),
        settings: BTreeMap::new(),
    };
    let calm = constant
        .iter()
        .all(|value| !may_raise(database, deployment, table, value, &any));
    calm.then_some(requested)
}

/// Whether computing `value`, which names no column, may raise under
/// `request`.
fn may_raise<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    value: &Expr,
    request: &Request,
) -> bool {
    let truth = truth(
        database,
        deployment,
        table,
        Expr::IsNull {
            expr: Box::new(value.clone()),
            syntax: IsNullSyntax::IsNull,
        },
        request,
        &Image::default(),
    );
    !matches!(truth, Ok(truth) if truth.raising == Raising::Never)
}

/// A gate's policies composed as PostgreSQL applies them, the permissive ones
/// under `OR`, the restrictive ones under `AND` onto that, and nothing
/// permitted without a permissive one.
pub(crate) fn predicate<P>(gate: &RowGate<'_, P>) -> String {
    gate_parts(gate).join(" AND ")
}

/// The predicates a row must meet each of to pass `gate`, the disjunction of
/// its permissive terms first and then each restrictive term, or `false`
/// alone when no permissive term applies.
pub(crate) fn gate_parts<P>(gate: &RowGate<'_, P>) -> Vec<String> {
    parts(
        gate.permissive()
            .iter()
            .map(|term| term.expression().expression()),
        gate.restrictive()
            .iter()
            .map(|term| term.expression().expression()),
    )
}

/// The predicates a row must meet each of to pass a gate of `permissive`
/// and `restrictive` terms, as [`gate_parts`] spells them.
pub(crate) fn parts<T: core::fmt::Display>(
    permissive: impl Iterator<Item = T>,
    restrictive: impl Iterator<Item = T>,
) -> Vec<String> {
    let permissive: Vec<String> = permissive.map(|term| format!("({term})")).collect();
    if permissive.is_empty() {
        return vec!["false".into()];
    }
    let mut parts = vec![format!("({})", permissive.join(" OR "))];
    parts.extend(restrictive.map(|term| format!("({term})")));
    parts
}

/// What `expression` can evaluate to on the row `image` holds, read by `request`.
pub(crate) fn truth<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
    expression: Expr,
    request: &Request,
    image: &Image,
) -> Result<ExpressionTruth, Error> {
    evaluated(
        database,
        deployment,
        table,
        &substituted(expression, &request.role, deployment),
        &column_pins(database, table, image, None)?,
        &setting_pins(request)?,
        None,
    )
}

/// `expression` with each read of the acting role replaced by `role` and
/// each read of the login role by the one `deployment` declares.
fn substituted(mut expression: Expr, role: &str, deployment: &Deployment) -> Expr {
    let _ = walk_expressions_mut(&mut expression, |expression| {
        if acting_role_read(expression) {
            *expression = Expr::Value(Value::SingleQuotedString(role.into()).into());
        } else if login_role_read(expression) {
            *expression =
                Expr::Value(Value::SingleQuotedString(deployment.login_role().into()).into());
        }
        ControlFlow::<()>::Continue(())
    });
    expression
}

/// What `expression` can evaluate to where each of `columns` and
/// `settings` holds, reusing what `memo` holds of a read under the same
/// pins.
fn evaluated<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    table: &DB::Table,
    expression: &Expr,
    columns: &[Expr],
    settings: &[Expr],
    memo: Option<&TruthMemo<'db>>,
) -> Result<ExpressionTruth, Error> {
    let mut assumptions: Vec<Assumption<'_, DB>> = columns
        .iter()
        .chain(settings)
        .map(|pin| Assumption::Expression {
            expression: pin,
            outcomes: Outcomes::TRUE,
        })
        .collect();
    assumptions.push(Assumption::Deployment(deployment));
    let case = IdentifierCase::AsWritten;
    Ok(match memo {
        Some(memo) => table.truth_under_memoized(database, expression, case, &assumptions, memo),
        None => table.truth_under(database, expression, case, &assumptions),
    }?)
}

/// Each value `image` holds of a column of `table` named in `read`, or of
/// every column where `read` is absent, as a condition the row meets.
fn column_pins<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    image: &Image,
    read: Option<&BTreeSet<String>>,
) -> Result<Vec<Expr>, Error> {
    let mut pins = Vec::new();
    for column in table.columns(database)? {
        let name = column.stored_column_name();
        if read.is_some_and(|read| !read.contains(&*name)) {
            continue;
        }
        let Some(value) = image.value(&name) else {
            continue;
        };
        let pin = match value {
            None => format!("{} IS NULL", quote_identifier(&name)),
            Some(value) => format!(
                "{} = CAST({} AS {})",
                quote_identifier(&name),
                quote_literal(value),
                column.data_type(database).name(database)
            ),
        };
        if let Ok(pin) = parse(&pin) {
            pins.push(pin);
        }
    }
    Ok(pins)
}

/// Each setting `request` sets, read either way `current_setting` reads it,
/// as a condition the session meets.
fn setting_pins(request: &Request) -> Result<Vec<Expr>, Error> {
    let mut pins = Vec::with_capacity(2 * request.settings.len());
    for (name, value) in &request.settings {
        for read in [
            format!("current_setting({}, true)", quote_literal(name)),
            format!("current_setting({})", quote_literal(name)),
        ] {
            pins.push(parse(&format!("{read} = {}", quote_literal(value)))?);
        }
    }
    Ok(pins)
}

/// The stored names of the columns of `table` that `expression` names,
/// absent where it may read the whole row, naming the table itself or a
/// wildcard.
fn read_columns<DB: DatabaseLike>(
    table: &DB::Table,
    expression: &Expr,
) -> Option<BTreeSet<String>> {
    let whole = table.stored_table_name();
    let mut read = BTreeSet::new();
    let flow = walk_expressions(expression, |node| {
        let named = match node {
            Expr::Identifier(name) => Some(name),
            Expr::CompoundIdentifier(parts) => parts.last(),
            Expr::Wildcard(_) | Expr::QualifiedWildcard(..) => return ControlFlow::Break(()),
            Expr::Function(call) if passes_wildcard(call) => return ControlFlow::Break(()),
            _ => None,
        };
        if let Some(name) = named {
            let name = stored_identifier(&name.value, name.quote_style.is_some());
            if name == whole {
                return ControlFlow::Break(());
            }
            read.insert(name.into_owned());
        }
        ControlFlow::Continue(())
    });
    flow.is_continue().then_some(read)
}

/// Whether `call` passes `*` or `name.*` as an argument.
fn passes_wildcard(call: &Function) -> bool {
    let FunctionArguments::List(list) = &call.args else {
        return false;
    };
    list.args.iter().any(|argument| {
        let (FunctionArg::Named { arg, .. }
        | FunctionArg::ExprNamed { arg, .. }
        | FunctionArg::Unnamed(arg)) = argument;
        matches!(
            arg,
            FunctionArgExpr::Wildcard | FunctionArgExpr::QualifiedWildcard(_)
        )
    })
}

/// Whether `expression` reads the role the session acts as.
pub(crate) fn acting_role_read(expression: &Expr) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    matches!(function.args, FunctionArguments::None)
        && function.name.0.len() == 1
        && ["current_user", "current_role", "user"]
            .iter()
            .any(|name| function.name.to_string().eq_ignore_ascii_case(name))
}

/// Whether `expression` reads the role the session logged in as.
fn login_role_read(expression: &Expr) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    matches!(function.args, FunctionArguments::None)
        && function.name.0.len() == 1
        && function
            .name
            .to_string()
            .eq_ignore_ascii_case("session_user")
}

pub(crate) fn parse(sql: &str) -> Result<Expr, Error> {
    Ok(Parser::new(&PostgreSqlDialect {})
        .try_with_sql(sql)?
        .parse_expr()?)
}

pub(crate) fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec};
    use sqlparser::ast::DataType;

    use super::*;

    #[test]
    fn a_setting_read_through_nullif_settles_the_row() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs
                USING (owner = NULLIF(current_setting('app.user_id', true), ''));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value(
                    "app.user_id",
                    SettingValue::Caller(sqlparser::ast::DataType::Text),
                )
                .expect("a caller setting"),
            ],
        )
        .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("owner".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let answer = |user: &str| {
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("alice"), Answer::Allowed);
        assert_eq!(answer("bob"), Answer::Filtered);
    }

    #[test]
    fn session_user_reads_the_login_role() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE login;
            CREATE ROLE app;
            GRANT app TO login;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT ON docs TO app;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY logged ON docs USING (session_user = owner);",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("login", ["app"], vec![]).expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let answer = |owner: &str| {
            let row: Image = [
                ("id".into(), Some("1".into())),
                ("owner".into(), Some(owner.into())),
            ]
            .into_iter()
            .collect();
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::new(),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("login"), Answer::Allowed);
        assert_eq!(answer("app"), Answer::Filtered);
    }

    #[test]
    fn an_image_names_each_column_as_postgresql_stores_it() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE TABLE Docs (Id INT PRIMARY KEY, OwnerId TEXT);
            GRANT SELECT ON Docs TO app;
            ALTER TABLE Docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON Docs USING (OwnerId = current_setting('app.user_id', true));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value(
                    "app.user_id",
                    SettingValue::Caller(sqlparser::ast::DataType::Text),
                )
                .expect("a caller setting"),
            ],
        )
        .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("ownerid".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let answer = |user: &str| {
            crate::judge(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["Id"] },
                &Request {
                    role: "app".into(),
                    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
                },
                Some(&row),
                None,
            )
            .expect("the row is judged")
        };
        assert_eq!(answer("alice"), Answer::Allowed);
        assert_eq!(answer("bob"), Answer::Filtered);
    }

    #[test]
    fn a_statement_naming_no_column_needs_the_privilege_on_some_column() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE columns_only;
            CREATE ROLE ungranted;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
            GRANT SELECT (id), INSERT (id), UPDATE (id) ON docs TO columns_only;",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("columns_only", ["columns_only", "ungranted"], vec![])
            .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let row: Image = [("id".into(), Some("1".into())), ("owner".into(), None)]
            .into_iter()
            .collect();
        let answer = |role: &str, statement: Statement<'_>| {
            let (existing, resulting) = match statement {
                Statement::Insert { .. } => (None, Some(&row)),
                _ => (Some(&row), None),
            };
            crate::judge(
                &database,
                &deployment,
                docs,
                statement,
                &Request {
                    role: role.into(),
                    settings: BTreeMap::new(),
                },
                existing,
                resulting,
            )
            .expect("the row is judged")
        };
        let denied = Answer::Raised(INSUFFICIENT_PRIVILEGE.into());
        for statement in [
            Statement::Select { columns: &[] },
            Statement::SelectLocking { columns: &[] },
            Statement::Insert { columns: &[] },
        ] {
            assert_eq!(answer("columns_only", statement), Answer::Allowed);
            assert_eq!(answer("ungranted", statement), denied);
        }
    }

    /// The judge of reading `docs`, gated by `policy` for every role, as
    /// `role`, handed to `answer` with the request with `app.x` set to
    /// `value` or left unset and a row.
    fn read_docs<T>(
        grant: &str,
        policy: &str,
        role: &str,
        value: Option<&str>,
        answer: impl FnOnce(&Judge<'_, ParserDB>, &Request, &Image) -> T,
    ) -> T {
        let database = ParserDB::parse::<PostgreSqlDialect>(&format!(
            "CREATE ROLE app;
            CREATE ROLE auditor;
            CREATE TABLE docs (id TEXT PRIMARY KEY, owner TEXT);
            CREATE TABLE members (doc TEXT, member TEXT);
            GRANT SELECT ON members TO app;
            {grant}
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY gate ON docs USING ({policy});"
        ))
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app", "auditor"],
            vec![
                SessionSetting::value("app.x", SettingValue::Scalar(DataType::Text))
                    .expect("a scalar setting")
                    .may_be_unset(),
            ],
        )
        .expect("a deployment");
        let docs = database
            .tables()
            .find(|table| table.table_name() == "docs")
            .expect("the table exists");
        let row: Image = [
            ("id".into(), Some("a".into())),
            ("owner".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let judge = Judge::new(
            &database,
            &deployment,
            docs,
            Statement::Select { columns: &["id"] },
            role,
        )
        .expect("the judge");
        let request = Request {
            role: role.into(),
            settings: value
                .map(|value| BTreeMap::from([("app.x".into(), value.into())]))
                .unwrap_or_default(),
        };
        answer(&judge, &request, &row)
    }

    /// `docs` gated by `policy` for every role, read by `role` with the
    /// request's `app.x` set to `value` or left unset.
    fn planned(grant: &str, policy: &str, role: &str, value: Option<&str>) -> Answer {
        read_docs(grant, policy, role, value, |judge, request, row| {
            judge
                .request(request)
                .expect("the role is prepared")
                .answer(Some(row), None)
                .expect("the row is judged")
        })
    }

    #[test]
    fn an_undecided_answer_names_the_parts_left_to_postgresql() {
        let unsettled = |policy: &str, value: Option<&str>| {
            read_docs(
                "GRANT SELECT ON docs TO app;",
                policy,
                "app",
                value,
                |judge, request, row| {
                    judge
                        .request(request)
                        .expect("the role is prepared")
                        .unsettled(Some(row), None)
                        .expect("the row is judged")
                },
            )
        };
        let shared = "owner = current_user OR (id = current_setting('app.x') \
            AND EXISTS (SELECT 1 FROM members AS m WHERE m.doc = id))";
        assert_eq!(
            unsettled(shared, None),
            ["planned current_setting('app.x')"]
        );
        assert_eq!(
            unsettled(shared, Some("a")),
            ["open EXISTS (SELECT 1 FROM members AS m WHERE m.doc = id)"]
        );
        assert_eq!(unsettled("owner = 'bob'", None), [] as [String; 0]);
        assert_eq!(
            unsettled(
                "owner = 'alice' AND NOT CAST(current_setting('app.x') AS INT) = 1",
                Some("z")
            ),
            ["raising CAST(current_setting('app.x') AS INT) = 1"]
        );
    }

    #[test]
    fn a_value_the_planner_computes_may_raise_before_a_false_clause() {
        let policy = "owner = 'nobody' AND id = current_setting('app.x')";
        let grant = "GRANT SELECT ON docs TO app;";
        assert_eq!(planned(grant, policy, "app", None), Answer::Undecided);
        assert_eq!(planned(grant, policy, "app", Some("a")), Answer::Filtered);
    }

    #[test]
    fn a_value_the_planner_computes_may_raise_before_the_privilege_check() {
        let policy = "id = current_setting('app.x')";
        let grant = "GRANT SELECT ON docs TO app;";
        assert_eq!(planned(grant, policy, "auditor", None), Answer::Undecided);
        assert_eq!(
            planned(grant, policy, "auditor", Some("a")),
            Answer::Raised(INSUFFICIENT_PRIVILEGE.into())
        );
        assert_eq!(
            planned(grant, "owner = current_user", "auditor", None),
            Answer::Raised(INSUFFICIENT_PRIVILEGE.into())
        );
    }

    #[test]
    fn a_value_compared_with_no_column_is_left_to_execution() {
        let policy = "owner = 'nobody' AND current_setting('app.x') = 'a'";
        let grant = "GRANT SELECT ON docs TO app;";
        assert_eq!(
            planned(grant, policy, "auditor", None),
            Answer::Raised(INSUFFICIENT_PRIVILEGE.into())
        );
    }

    #[test]
    fn recursive_policies_raise_before_the_privilege_check() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE TABLE ra (id INT);
            CREATE TABLE rb (id INT);
            GRANT SELECT ON rb TO app;
            ALTER TABLE ra ENABLE ROW LEVEL SECURITY;
            ALTER TABLE rb ENABLE ROW LEVEL SECURITY;
            CREATE POLICY pa ON ra USING (EXISTS (SELECT 1 FROM rb WHERE rb.id = ra.id));
            CREATE POLICY pb ON rb USING (EXISTS (SELECT 1 FROM ra WHERE ra.id = rb.id));",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("app", ["app"], vec![]).expect("a deployment");
        let ra = database
            .tables()
            .find(|table| table.table_name() == "ra")
            .expect("the table exists");
        let row: Image = [("id".into(), Some("1".into()))].into_iter().collect();
        let answer = crate::judge(
            &database,
            &deployment,
            ra,
            Statement::Select { columns: &["id"] },
            &Request {
                role: "app".into(),
                settings: BTreeMap::new(),
            },
            Some(&row),
            None,
        )
        .expect("the row is judged");
        assert_eq!(answer, Answer::Raised(INFINITE_RECURSION.into()));
    }

    #[test]
    fn a_prepared_judge_answers_only_the_role_it_was_prepared_for() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE ROLE auditor;
            CREATE TABLE docs (id INT, owner TEXT);
            GRANT SELECT ON docs TO app, auditor;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs USING (owner = current_user);",
        )
        .expect("the schema parses");
        let deployment = Deployment::new("app", ["app", "auditor"], vec![]).expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let judge = crate::Judge::new(
            &database,
            &deployment,
            docs,
            Statement::Select {
                columns: &["id", "owner"],
            },
            "app",
        )
        .expect("the judge is prepared");
        let owned = |owner: &str| -> Image {
            [
                ("id".into(), Some("1".into())),
                ("owner".into(), Some(owner.into())),
            ]
            .into_iter()
            .collect()
        };
        let acting = |role: &str| Request {
            role: role.into(),
            settings: BTreeMap::new(),
        };
        let answer = |role: &str, owner: &str| {
            judge
                .request(&acting(role))?
                .answer(Some(&owned(owner)), None)
        };
        assert_eq!(answer("app", "app").expect("judged"), Answer::Allowed);
        assert_eq!(answer("app", "auditor").expect("judged"), Answer::Filtered);
        assert!(matches!(
            answer("auditor", "auditor"),
            Err(Error::UnpreparedRole { .. })
        ));
    }

    #[test]
    fn a_setting_read_inside_a_helper_reads_the_request() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE app;
            CREATE ROLE helper_owner;
            CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, tenant UUID);
            GRANT SELECT ON docs TO app;
            CREATE FUNCTION caller() RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER
                SET search_path = pg_catalog
                AS $$ SELECT current_setting('app.user_id', true) $$;
            ALTER FUNCTION caller() OWNER TO helper_owner;
            CREATE FUNCTION tenant() RETURNS UUID LANGUAGE sql STABLE
                AS $$ SELECT NULLIF(current_setting('app.tenant', true), '')::uuid $$;
            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
            CREATE POLICY own ON docs USING (owner = caller() AND tenant = tenant());",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                    .expect("a caller setting")
                    .may_be_unset(),
                SessionSetting::value("app.tenant", SettingValue::Scalar(DataType::Uuid))
                    .expect("a tenant setting")
                    .may_be_unset(),
            ],
        )
        .expect("a deployment");
        let docs = database.tables().next().expect("the table exists");
        let judge = Judge::new(
            &database,
            &deployment,
            docs,
            Statement::Select { columns: &["id"] },
            "app",
        )
        .expect("the judge");
        let tenant = "6f1c2b3a-0d4e-4f5a-8b6c-7d8e9f0a1b2c";
        let row: Image = [
            ("id".into(), Some("1".into())),
            ("owner".into(), Some("alice".into())),
            ("tenant".into(), Some(tenant.into())),
        ]
        .into_iter()
        .collect();
        let answer = |user: &str| {
            let request = Request {
                role: "app".into(),
                settings: BTreeMap::from([
                    ("app.user_id".into(), user.into()),
                    ("app.tenant".into(), tenant.into()),
                ]),
            };
            judge
                .request(&request)
                .expect("the role is prepared")
                .answer(Some(&row), None)
                .expect("the row is judged")
        };
        assert_eq!(answer("alice"), Answer::Allowed);
        assert_eq!(answer("bob"), Answer::Filtered);
    }

    #[test]
    fn a_gate_reads_the_row_however_it_names_its_columns() {
        let grant = "GRANT SELECT ON docs TO app;";
        let answer = |policy| planned(grant, policy, "app", None);
        assert_eq!(answer("OWNER = 'alice'"), Answer::Allowed);
        assert_eq!(answer("docs.owner = 'alice' AND id = 'a'"), Answer::Allowed);
    }

    #[test]
    fn a_setting_name_cast_to_text_reads_the_request() {
        for policy in [
            "owner = current_setting('app.user_id'::text, true)",
            "owner = caller()",
        ] {
            let database = ParserDB::parse::<PostgreSqlDialect>(&format!(
                "CREATE ROLE app;
                CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
                GRANT SELECT ON docs TO app;
                CREATE FUNCTION caller() RETURNS TEXT LANGUAGE sql STABLE
                    AS $$ SELECT current_setting('app.user_id'::text, true) $$;
                ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
                CREATE POLICY own ON docs USING ({policy});"
            ))
            .expect("the schema parses");
            let deployment = Deployment::new(
                "app",
                ["app"],
                vec![
                    SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                        .expect("a caller setting")
                        .may_be_unset(),
                ],
            )
            .expect("a deployment");
            let docs = database.tables().next().expect("the table exists");
            let judge = Judge::new(
                &database,
                &deployment,
                docs,
                Statement::Select { columns: &["id"] },
                "app",
            )
            .expect("the judge");
            let row: Image = [
                ("id".into(), Some("1".into())),
                ("owner".into(), Some("alice".into())),
            ]
            .into_iter()
            .collect();
            let answer = |user: &str| {
                let request = Request {
                    role: "app".into(),
                    settings: BTreeMap::from([("app.user_id".into(), user.into())]),
                };
                judge
                    .request(&request)
                    .expect("the role is prepared")
                    .answer(Some(&row), None)
                    .expect("the row is judged")
            };
            assert_eq!(answer("alice"), Answer::Allowed, "{policy}");
            assert_eq!(answer("bob"), Answer::Filtered, "{policy}");
        }
    }
}
