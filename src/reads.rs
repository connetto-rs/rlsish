use alloc::{
    borrow::{Cow, ToOwned},
    boxed::Box,
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{mem, ops::ControlFlow, ptr};

use sql_traits::{
    errors::LookupError,
    prelude::*,
    utils::{
        identifier_resolution::{stored_ident_name, stored_identifier},
        walk::{self, walk, walk_expressions},
    },
};
use sqlparser::ast::{
    BinaryOperator, DataType, Expr, FunctionArg, FunctionArgExpr, FunctionArguments,
    FunctionSecurity, GroupByExpr, Ident, InTarget, JoinConstraint, JoinOperator, ObjectName,
    ObjectNamePart, Query, Select, SelectItem, SetExpr, Statement as SqlStatement, TableAlias,
    TableFactor, TableWithJoins, Value, Visitor, VisitorMut, WildcardAdditionalOptions,
};

use crate::{
    Error, Image, Request, Statement,
    judge::{acting_role_read, gate_parts, parse, predicate, quote_identifier, truth},
};

/// One place a statement's policies read a table, with the condition a row of
/// that table must meet before the read sees it.
///
/// The read names its table by the schema and name PostgreSQL stores, so it
/// outlives the schema borrow that listed it and resolves the table in
/// whichever schema it is asked against.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Read {
    schema: Option<String>,
    name: String,
    relevance: Option<String>,
}

impl Read {
    /// The read of `table` under `relevance`.
    fn of<T: TableLike>(table: &T, relevance: Option<String>) -> Self {
        Self {
            schema: table.stored_table_schema().map(Cow::into_owned),
            name: table.stored_table_name().into_owned(),
            relevance,
        }
    }

    /// The stored schema of the table read, absent when the table names none.
    #[must_use]
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// The stored name of the table read.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The table read, as `database` holds it, absent when it holds none of
    /// that stored schema and name.
    #[must_use]
    pub fn table<'db, DB: DatabaseLike>(&self, database: &'db DB) -> Option<&'db DB::Table> {
        database.table_by_stored_identity(self.schema(), &self.name)
    }

    /// Whether the read reads `table`.
    #[cfg(feature = "parity")]
    pub(crate) fn reads<T: TableLike>(&self, table: &T) -> bool {
        table.stored_table_name() == self.name
            && table.stored_table_schema().as_deref() == self.schema()
    }

    /// The table read, as `database` holds it.
    pub(crate) fn resolved<'db, DB: DatabaseLike>(
        &self,
        database: &'db DB,
    ) -> Result<&'db DB::Table, Error> {
        self.table(database).ok_or_else(|| {
            Error::UnresolvedRelation(match &self.schema {
                Some(schema) => format!("{schema}.{}", self.name),
                None => self.name.clone(),
            })
        })
    }

    /// The conjuncts of the read's `WHERE` and inner join `ON` that mention
    /// only the read table's columns and the session, as one predicate over
    /// the table's columns, absent when none does.
    #[must_use]
    pub fn relevance(&self) -> Option<&str> {
        self.relevance.as_deref()
    }

    /// Whether `row` of the read table may reach the read when `request`
    /// runs it, so that inserting or deleting the row may change what
    /// `request` sees through the policies.
    ///
    /// Answers `false` only when the row and the request settle the
    /// relevance false or `NULL`.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when `database` holds no table of the read's
    /// schema and name, or cannot evaluate the relevance.
    pub fn concerns<DB: DatabaseLike>(
        &self,
        database: &DB,
        deployment: &Deployment,
        request: &Request,
        row: &Image,
    ) -> Result<bool, Error> {
        let table = self.resolved(database)?;
        let Some(relevance) = &self.relevance else {
            return Ok(true);
        };
        let truth = truth(database, deployment, table, parse(relevance)?, request, row)?;
        Ok(truth.outcomes.truth || truth.raising != Raising::Never)
    }
}

/// Every read of a table the gates of `statement` on `table` make when
/// `role` acts, and the request settings they read.
///
/// The walk enters every subquery of the gates' policies, the body of every
/// helper they call and the `SELECT` policies of every table read where they
/// apply to the reader, who is `role` in a policy, the owner in a
/// `SECURITY DEFINER` body and the owner of a view not marked
/// `security_invoker`. It expands each table's policies and each helper's
/// body once per reader and definer owner. A table a helper body reads where
/// the walk cannot place the read is listed with no relevance.
///
/// # Errors
///
/// Returns an [`Error`] when the role is not declared, a read names no
/// relation the schema holds, or a definer helper or view has no known owner.
pub fn reads<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<Reads, Error> {
    let walk = walked(database, table, statement, role, false)?;
    let mut named = walk.settings;
    named.extend(walk.written);
    Ok(Reads {
        reads: distinct(walk.reads),
        settings: Settings {
            named,
            every: walk.every_setting,
        },
    })
}

/// `reads` with each read listed once, in the order first met.
fn distinct(reads: Vec<Read>) -> Vec<Read> {
    let mut distinct: Vec<Read> = Vec::with_capacity(reads.len());
    for read in reads {
        if !distinct.contains(&read) {
            distinct.push(read);
        }
    }
    distinct
}

/// What a statement's policies read, the answer to [`reads`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Reads {
    reads: Vec<Read>,
    settings: Settings,
}

impl Reads {
    /// Every read of a table, one per place a table is read.
    #[must_use]
    pub fn reads(&self) -> &[Read] {
        &self.reads
    }

    /// The request settings the policies read, through the helpers they call
    /// and the policies of every table they read.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }
}

/// The settings the gates of `statement` on `table` read in their own text,
/// and those PostgreSQL reads on its own while it runs them, in helper and
/// view bodies and the policies of the tables they read, absent when any
/// setting may be read there.
pub(crate) fn split_settings<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<(BTreeSet<String>, Option<BTreeSet<String>>), Error> {
    let walk = walked(database, table, statement, role, false)?;
    Ok((walk.written, (!walk.every_setting).then_some(walk.settings)))
}

/// The values PostgreSQL's planner may compute while it plans the scan
/// `statement` makes of `table` for `role`, each column-free side of a
/// comparison with a column and each column-free argument of a call, in the
/// gates that filter the scan, the helper and view bodies they reach and the
/// policies of the tables they read, as [`reads`] walks them.
pub(crate) fn planned<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<Vec<Expr>, Error> {
    Ok(walked(database, table, statement, role, true)?.planned)
}

/// The request settings a statement's policies read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Settings {
    named: BTreeSet<String>,
    every: bool,
}

impl Settings {
    /// Each setting read by a name written in place, ASCII-lowercased as
    /// PostgreSQL compares setting names.
    pub fn named(&self) -> impl Iterator<Item = &str> {
        self.named.iter().map(String::as_str)
    }

    /// Whether some read names its setting by a computed name, or sits in a
    /// body rlsish does not read through, so that any setting may matter.
    #[must_use]
    pub const fn every(&self) -> bool {
        self.every
    }

    /// Whether the policies' answer may depend on `setting`.
    #[must_use]
    pub fn reads(&self, setting: &str) -> bool {
        self.every
            || self
                .named
                .iter()
                .any(|named| named.eq_ignore_ascii_case(setting))
    }
}

/// Walks the gates a statement on `table` passes for `role`, only those that
/// filter its scan when `scanned`.
fn walked<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    statement: Statement<'_>,
    role: &str,
    scanned: bool,
) -> Result<Walk<'db, DB>, Error> {
    let role = database
        .role(role)
        .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
    let mut walk = Walk {
        database,
        reads: Vec::new(),
        reached: Vec::new(),
        entered: vec![Entered {
            expansion: Expansion::Policies(table),
            reader: ActingRole::Declared(role),
            definer: None,
            tables: None,
        }],
        settings: BTreeSet::new(),
        written: BTreeSet::new(),
        every_setting: false,
        planned: Vec::new(),
        clock: false,
        depth: 0,
    };
    let scope = Scope {
        reader: ActingRole::Declared(role),
        definer: None,
        path: None,
    };
    if let RowSecurity::Gated(gates) =
        table.row_security(statement.row_statement(), role, database)?
    {
        for term in gates
            .iter()
            .filter(|gate| !scanned || gate.failure() == GateFailure::Filter)
            .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
        {
            walk.expression(term.expression().expression(), scope)?;
        }
    }
    Ok(walk)
}

/// Who reads a table's rows where the walk stands, and what `current_user`
/// answers there.
struct Scope<'s, 'db, DB: DatabaseLike> {
    /// The role whose row policies filter a read.
    reader: ActingRole<'db, DB::Role>,
    /// The owner a `SECURITY DEFINER` body runs as, absent where
    /// `current_user` reads the request's role.
    definer: Option<&'db str>,
    /// The `search_path` a helper body pins, absent where the database's
    /// path resolves names.
    path: Option<&'s [(Cow<'db, str>, bool)]>,
}

#[expect(
    clippy::expl_impl_clone_on_copy,
    reason = "a derive would bound `DB` by `Clone`"
)]
impl<DB: DatabaseLike> Clone for Scope<'_, '_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> Copy for Scope<'_, '_, DB> {}

/// A table's `SELECT` policies or a helper's body, as the walk expands it.
enum Expansion<'db, DB: DatabaseLike> {
    Policies(&'db DB::Table),
    Body(&'db DB::Function),
}

#[expect(
    clippy::expl_impl_clone_on_copy,
    reason = "a derive would bound `DB` by `Clone`"
)]
impl<DB: DatabaseLike> Clone for Expansion<'_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> Copy for Expansion<'_, DB> {}

impl<DB: DatabaseLike> Expansion<'_, DB> {
    /// Whether both expand the same table's policies or the same body.
    fn is(self, other: Self) -> bool {
        match (self, other) {
            (Self::Policies(left), Self::Policies(right)) => ptr::eq(left, right),
            (Self::Body(left), Self::Body(right)) => ptr::eq(left, right),
            _ => false,
        }
    }
}

/// An expansion the walk entered, with the reader and definer owner it
/// entered it as.
struct Entered<'db, DB: DatabaseLike> {
    expansion: Expansion<'db, DB>,
    reader: ActingRole<'db, DB::Role>,
    definer: Option<&'db str>,
    /// Every table read beneath the expansion, absent while the walk stands
    /// inside it.
    tables: Option<Vec<&'db DB::Table>>,
}

impl<'db, DB: DatabaseLike> Entered<'db, DB> {
    /// Whether this is `expansion` entered as `reader` and `definer`.
    fn is(
        &self,
        expansion: Expansion<'db, DB>,
        reader: ActingRole<'db, DB::Role>,
        definer: Option<&str>,
    ) -> bool {
        self.expansion.is(expansion)
            && self.definer == definer
            && match (self.reader, reader) {
                (ActingRole::Declared(left), ActingRole::Declared(right)) => ptr::eq(left, right),
                (ActingRole::Public, ActingRole::Public) => true,
                _ => false,
            }
    }
}

/// The reads found so far and what the walk stands inside.
struct Walk<'db, DB: DatabaseLike> {
    database: &'db DB,
    reads: Vec<Read>,
    /// The table of every read, and of every read beneath an expansion the
    /// walk met again, in the order the walk reached them.
    reached: Vec<&'db DB::Table>,
    /// Every expansion the walk entered, which it does not expand again.
    entered: Vec<Entered<'db, DB>>,
    /// The settings read by a name written in place where PostgreSQL reads
    /// them on its own, in a body or a read table's policies, lowercased.
    settings: BTreeSet<String>,
    /// The settings read by a name written in place in the gates' own text,
    /// lowercased.
    written: BTreeSet<String>,
    /// Whether some setting read or helper body leaves the setting unnamed.
    every_setting: bool,
    /// The values PostgreSQL's planner may compute, as [`planned`] lists them.
    planned: Vec<Expr>,
    /// Whether some expression reads the clock, or some helper body the walk
    /// does not read through may.
    clock: bool,
    /// How many bodies and read tables' policies the walk stands inside.
    depth: usize,
}

/// One relation a `FROM` clause names, as its columns are told apart.
struct Item<'a> {
    /// The name the clause qualifies the item's columns with.
    qualifier: Option<&'a Ident>,
    /// The stored name of the relation, which qualifies its columns without
    /// an alias.
    name: Option<Cow<'a, str>>,
    /// The stored names of the item's columns, absent when the walk does not
    /// know them.
    columns: Option<Vec<Cow<'a, str>>>,
}

impl<'db, DB: DatabaseLike> Walk<'db, DB> {
    /// Walks every query and call inside `expression`.
    fn expression(&mut self, expression: &Expr, scope: Scope<'_, 'db, DB>) -> Result<(), Error> {
        let ctes = cte_names(expression);
        let mut visitor = Visiting {
            walk: self,
            scope,
            ctes: &ctes,
        };
        match walk(expression, &mut visitor) {
            ControlFlow::Break(error) => Err(error),
            ControlFlow::Continue(()) => Ok(()),
        }
    }

    /// Walks every query and call inside `query`.
    fn query(&mut self, query: &Query, scope: Scope<'_, 'db, DB>) -> Result<(), Error> {
        let ctes = cte_names(query);
        let mut visitor = Visiting {
            walk: self,
            scope,
            ctes: &ctes,
        };
        match walk(query, &mut visitor) {
            ControlFlow::Break(error) => Err(error),
            ControlFlow::Continue(()) => Ok(()),
        }
    }

    /// Records every table `select` reads directly, each with the conjuncts
    /// that filter its rows alone.
    fn select(
        &mut self,
        select: &Select,
        scope: Scope<'_, 'db, DB>,
        ctes: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let mut shared: Vec<&Expr> = Vec::new();
        if let Some(selection) = &select.selection {
            conjuncts(selection, &mut shared);
        }
        let mut factors: Vec<Factor<'_>> = Vec::new();
        for from in &select.from {
            flatten(from, &mut factors, &mut shared);
        }
        let mut relations = Vec::with_capacity(factors.len());
        for each in &factors {
            relations.push(self.relation(each.relation, scope, ctes)?);
        }
        let items: Vec<Item<'_>> = factors
            .iter()
            .zip(&relations)
            .map(|(each, relation)| item(self.database, each.relation, *relation))
            .collect::<Result<_, _>>()?;
        for (position, (each, relation)) in factors.iter().zip(relations).enumerate() {
            match relation {
                Some(Relation::Table(table)) => {
                    // A row an outer join drops still leaves a row padded with
                    // `NULL`, which the `WHERE` judges in its place.
                    let filtering = if each.nullable { &[][..] } else { &shared[..] };
                    let mut relevant = Vec::new();
                    for conjunct in filtering.iter().chain(&each.own) {
                        let conjunct = (*conjunct).clone();
                        if let Some(conjunct) =
                            self.attributed(conjunct, &items, position, scope)?
                        {
                            relevant.push(conjunct);
                        }
                    }
                    self.read(table, conjunction(&relevant));
                    self.policies(table, scope)?;
                }
                Some(Relation::View(view)) => self.view(view, scope)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// The relation a `FROM` item names, absent for a `WITH` name, a call, a
    /// subquery or any other item that names none.
    fn relation(
        &self,
        factor: &TableFactor,
        scope: Scope<'_, 'db, DB>,
        ctes: &BTreeSet<String>,
    ) -> Result<Option<Relation<'db, DB>>, Error> {
        let TableFactor::Table {
            name, args: None, ..
        } = factor
        else {
            return Ok(None);
        };
        let Some(target) = target(name) else {
            return Err(Error::UnresolvedRelation(name.to_string()));
        };
        if target.schema().is_none()
            && ctes.contains(stored_identifier(target.name(), target.name_is_quoted()).as_ref())
        {
            return Ok(None);
        }
        let relation = match scope.path {
            Some(path) => self.database.resolve_target_relation_on_path(
                target,
                path,
                IdentifierCase::AsWritten,
            )?,
            None => self
                .database
                .resolve_target_relation(target, IdentifierCase::AsWritten)?,
        };
        relation
            .map(Some)
            .ok_or_else(|| Error::UnresolvedRelation(name.to_string()))
    }

    /// Records a read of `table` under `relevance`.
    fn read(&mut self, table: &'db DB::Table, relevance: Option<String>) {
        self.reads.push(Read::of(table, relevance));
        self.reached.push(table);
    }

    /// Enters `expansion` as `reader` and `definer`, answering its position
    /// among the entered expansions, or absent when the walk entered it
    /// before, which reaches again every table read beneath it.
    fn enter(
        &mut self,
        expansion: Expansion<'db, DB>,
        reader: ActingRole<'db, DB::Role>,
        definer: Option<&'db str>,
    ) -> Option<usize> {
        if let Some(entered) = self
            .entered
            .iter()
            .find(|entered| entered.is(expansion, reader, definer))
        {
            if let Some(tables) = &entered.tables {
                self.reached.extend_from_slice(tables);
            }
            return None;
        }
        self.entered.push(Entered {
            expansion,
            reader,
            definer,
            tables: None,
        });
        Some(self.entered.len() - 1)
    }

    /// Leaves the expansion entered at `position`, which reached every table
    /// from `first` on.
    fn leave(&mut self, position: usize, first: usize) {
        let mut tables = self.reached.split_off(first);
        tables.sort_unstable_by_key(|table| ptr::from_ref::<DB::Table>(table).addr());
        tables.dedup_by(|left, right| ptr::eq(*left, *right));
        self.reached.extend_from_slice(&tables);
        self.entered[position].tables = Some(tables);
    }

    /// Walks the `SELECT` policies `table` applies to the scope's reader.
    fn policies(&mut self, table: &'db DB::Table, scope: Scope<'_, 'db, DB>) -> Result<(), Error> {
        let first = self.reached.len();
        let Some(position) = self.enter(Expansion::Policies(table), scope.reader, scope.definer)
        else {
            return Ok(());
        };
        if let RowSecurity::Gated(gates) =
            table.row_security(RowStatement::Select, scope.reader, self.database)?
        {
            let inner = Scope {
                path: None,
                ..scope
            };
            self.depth += 1;
            let walked = gates
                .iter()
                .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
                .try_for_each(|term| self.expression(term.expression().expression(), inner));
            self.depth -= 1;
            walked?;
        }
        self.leave(position, first);
        Ok(())
    }

    /// Walks a view's definition as the role that reads its tables.
    fn view(&mut self, view: &'db DB::View, scope: Scope<'_, 'db, DB>) -> Result<(), Error> {
        let reader = if view.is_security_invoker() {
            scope.reader
        } else {
            ActingRole::Declared(
                view.owner(self.database)?
                    .and_then(|owner| self.database.role(owner))
                    .ok_or_else(|| Error::UnsettledOwner(view.view_name().to_owned()))?,
            )
        };
        self.depth += 1;
        let walked = self.query(
            view.definition(),
            Scope {
                reader,
                path: None,
                ..scope
            },
        );
        self.depth -= 1;
        walked
    }

    /// Walks the body of every helper `call` may reach.
    fn call<'c>(
        &mut self,
        call: impl Into<WrittenCall<'c>>,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<(), Error> {
        let reached: Vec<&'db DB::Function> = self
            .database
            .functions_reached_by(call, IdentifierCase::AsWritten)?
            .collect();
        reached
            .into_iter()
            .try_for_each(|function| self.function(function, scope))
    }

    /// Walks one helper's body as the role it reads its tables as.
    fn function(
        &mut self,
        function: &'db DB::Function,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<(), Error> {
        if function.origin(self.database) == CatalogOrigin::Builtin {
            return Ok(());
        }
        let (reader, definer) = match function.security_mode() {
            FunctionSecurity::Definer => {
                let owner = function
                    .owner(self.database)?
                    .ok_or_else(|| Error::UnsettledOwner(function.name().to_owned()))?;
                let role = self
                    .database
                    .role(owner)
                    .ok_or_else(|| Error::UndeclaredRole(owner.to_owned()))?;
                (ActingRole::Declared(role), Some(owner))
            }
            FunctionSecurity::Invoker => (scope.reader, scope.definer),
        };
        let first = self.reached.len();
        let Some(position) = self.enter(Expansion::Body(function), reader, definer) else {
            return Ok(());
        };
        let path = function.search_path(self.database)?;
        let body = Scope {
            reader,
            definer,
            path: path.as_deref(),
        };
        self.depth += 1;
        let walked = self.body(function, body);
        self.depth -= 1;
        walked?;
        // A table the body reads where the walk placed no read is still read.
        for table in function.referenced_tables(self.database)? {
            if !self.reached[first..]
                .iter()
                .any(|reached| ptr::eq(*reached, table))
            {
                self.read(table, None);
                self.policies(table, body)?;
            }
        }
        self.leave(position, first);
        Ok(())
    }

    /// Walks the statements of a body, or the helpers it calls when its
    /// language is not SQL.
    fn body(
        &mut self,
        function: &'db DB::Function,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<(), Error> {
        if !function
            .language()
            .is_some_and(|language| language.eq_ignore_ascii_case("sql"))
        {
            self.every_setting = true;
            self.clock = true;
            for called in function.referenced_functions(self.database)? {
                self.function(called, scope)?;
            }
            return Ok(());
        }
        let body = match function.parsed_body(self.database) {
            Ok(body) => body,
            Err(LookupError::FunctionBodyUnavailable { .. }) => {
                self.every_setting = true;
                self.clock = true;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        match body {
            ParsedBody::Return(expression) | ParsedBody::Expression(expression) => {
                self.expression(&expression, scope)
            }
            ParsedBody::Statements(statements) | ParsedBody::Atomic(statements) => statements
                .iter()
                .filter_map(|statement| match statement {
                    SqlStatement::Query(query) => Some(query),
                    _ => None,
                })
                .try_for_each(|query| self.query(query, scope)),
            ParsedBody::Select(_) | ParsedBody::PlPgSql(_) => {
                self.every_setting = true;
                self.clock = true;
                Ok(())
            }
        }
    }

    /// `conjunct` over the columns of `items[position]` and the session
    /// alone, each column bare and the helpers it calls inlined where they
    /// return a session expression, absent when it reads anything else.
    ///
    /// The row set an `IN` compares with, as [`Walk::row_set`] tells it, is
    /// left as written.
    fn attributed(
        &self,
        mut conjunct: Expr,
        items: &[Item<'_>],
        position: usize,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<Option<Expr>, Error> {
        let mut attributing = Attributing {
            walk: self,
            items,
            position,
            scope,
            row_sets: RowSets::default(),
        };
        match walk::walk_mut(&mut conjunct, &mut attributing) {
            ControlFlow::Continue(()) => Ok(Some(conjunct)),
            ControlFlow::Break(None) => Ok(None),
            ControlFlow::Break(Some(error)) => Err(error),
        }
    }

    /// Whether `query` returns the rows of the one call in its `FROM`, each
    /// value it returns a column of those rows, the call's arguments reading
    /// only the session and every helper it reaches reading no table.
    fn row_set(&self, query: &Query, scope: Scope<'_, 'db, DB>) -> Result<bool, Error> {
        let SetExpr::Select(select) = query.body.as_ref() else {
            return Ok(false);
        };
        let [from] = select.from.as_slice() else {
            return Ok(false);
        };
        let (name, arguments, alias) = match &from.relation {
            TableFactor::Table {
                name,
                args: Some(args),
                alias,
                ..
            } => (name, args.args.as_slice(), alias.as_ref()),
            TableFactor::Function {
                name, args, alias, ..
            } => (name, args.as_slice(), alias.as_ref()),
            _ => return Ok(false),
        };
        if query.with.is_some()
            || query.order_by.is_some()
            || query.limit_clause.is_some()
            || query.fetch.is_some()
            || !from.joins.is_empty()
            || select.selection.is_some()
            || select.having.is_some()
            || !matches!(&select.group_by, GroupByExpr::Expressions(grouped, _) if grouped.is_empty())
            || !select
                .projection
                .iter()
                .all(|item| returned(item, name, alias))
        {
            return Ok(false);
        }
        for argument in arguments {
            let (FunctionArg::Unnamed(FunctionArgExpr::Expr(argument))
            | FunctionArg::Named {
                arg: FunctionArgExpr::Expr(argument),
                ..
            }
            | FunctionArg::ExprNamed {
                arg: FunctionArgExpr::Expr(argument),
                ..
            }) = argument
            else {
                return Ok(false);
            };
            if self.attributed(argument.clone(), &[], 0, scope)?.is_none() {
                return Ok(false);
            }
        }
        let Some(call) = WrittenCall::relation(&from.relation) else {
            return Ok(false);
        };
        for function in self
            .database
            .functions_reached_by(call, IdentifierCase::AsWritten)?
        {
            if !self.reads_no_table(function)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Adds to `relevant` the `SELECT` gates `member`'s policies put on its
    /// rows for `role`, attributed to `items[0]`, after checking that `role`
    /// may read every member column `pairs` and `relevant` name, and answers
    /// the term's dependencies and whether their walk or `relevant` reads the
    /// clock.
    ///
    /// A gate that reads more than the member row and the session is
    /// attributed part by part, its permissive disjunction and each
    /// restrictive term, and adds the conjunction of the parts that read only
    /// them. The parts left out make every read of the member policies a
    /// dependency.
    fn member_gates(
        &mut self,
        member: &'db DB::Table,
        role: &'db DB::Role,
        items: &[Item<'_>],
        scope: Scope<'_, 'db, DB>,
        pairs: &[(String, String)],
        relevant: &mut Vec<Expr>,
    ) -> Result<(Vec<Read>, bool), Error> {
        let mut read: Vec<String> = pairs.iter().map(|(_, member)| member.clone()).collect();
        for condition in relevant.iter() {
            let _ = walk(
                condition,
                &mut MemberColumns {
                    read: &mut read,
                    row_sets: RowSets::default(),
                },
            );
        }
        let read: Vec<String> = read.iter().map(|name| quote_identifier(name)).collect();
        let read: Vec<&str> = read.iter().map(String::as_str).collect();
        if !(Statement::Select { columns: &read }).privileged(self.database, member, role)? {
            return Err(Error::NotATerm("the role may not read the member columns"));
        }
        let gates = match member.row_security(RowStatement::Select, role, self.database)? {
            RowSecurity::Exempt(_) => Vec::new(),
            RowSecurity::InfiniteRecursion { .. } => {
                return Err(Error::NotATerm("the member table's policies recurse"));
            }
            RowSecurity::Gated(gates) => gates,
        };
        let mut left_out = false;
        for gate in &gates {
            if let Some(whole) = self.attributed(parse(&predicate(gate))?, items, 0, scope)? {
                relevant.push(whole);
                continue;
            }
            left_out = true;
            let mut kept = None;
            for part in gate_parts(gate) {
                let Some(part) = self.attributed(parse(&part)?, items, 0, scope)? else {
                    continue;
                };
                kept = Some(match kept {
                    None => part,
                    Some(conjunction) => Expr::BinaryOp {
                        left: Box::new(conjunction),
                        op: BinaryOperator::And,
                        right: Box::new(part),
                    },
                });
            }
            relevant.extend(kept);
        }
        let (dependencies, dependencies_read_clock) = if left_out {
            let walk = walked(
                self.database,
                member,
                Statement::Select { columns: &[] },
                role.name(),
                false,
            )?;
            if walk.reads.is_empty() {
                return Err(Error::NotATerm(
                    "a member table policy reads more than the member row and the session \
                     but reads no table",
                ));
            }
            (distinct(walk.reads), walk.clock)
        } else {
            (Vec::new(), false)
        };
        for condition in relevant.iter() {
            self.expression(condition, scope)?;
        }
        Ok((dependencies, dependencies_read_clock || self.clock))
    }

    /// Rewrites one node of a conjunct whose children are already rewritten,
    /// answering whether the node reads only the item's columns and the
    /// session.
    fn session(
        &self,
        expression: &mut Expr,
        items: &[Item<'_>],
        position: usize,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<bool, Error> {
        match expression {
            Expr::Identifier(name) => {
                let Some(column) = column_of(items, position, None, name) else {
                    return Ok(false);
                };
                *expression = Expr::Identifier(Ident::with_quote('"', column));
            }
            Expr::CompoundIdentifier(parts) => {
                let [.., qualifier, name] = parts.as_slice() else {
                    return Ok(false);
                };
                let Some(column) = column_of(items, position, Some(qualifier), name) else {
                    return Ok(false);
                };
                *expression = Expr::Identifier(Ident::with_quote('"', column));
            }
            Expr::Function(_) if acting_role_read(expression) => {
                if let Some(owner) = scope.definer {
                    *expression = Expr::Value(Value::SingleQuotedString(owner.into()).into());
                }
            }
            Expr::Function(call) => {
                let reached: Vec<&'db DB::Function> = self
                    .database
                    .functions_reached_by(&*call, IdentifierCase::AsWritten)?
                    .filter(|function| function.origin(self.database) != CatalogOrigin::Builtin)
                    .collect();
                match reached.as_slice() {
                    [] => {}
                    [function] if no_arguments(&call.args) => {
                        match self.inlined(function, scope)? {
                            Some(inlined) => *expression = Expr::Nested(Box::new(inlined)),
                            None if self.reads_no_table(function)? => {}
                            None => return Ok(false),
                        }
                    }
                    reached => {
                        for function in reached {
                            if !self.reads_no_table(function)? {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
            Expr::Subquery(query) => {
                let Some(projected) = projection_mut(query) else {
                    return Ok(false);
                };
                *expression = Expr::Nested(Box::new(mem::replace(
                    projected,
                    Expr::Value(Value::Null.into()),
                )));
            }
            Expr::Exists { .. }
            | Expr::In {
                target: InTarget::Table { .. },
                ..
            } => return Ok(false),
            Expr::Value(value) if matches!(value.value, Value::Placeholder(_)) => return Ok(false),
            _ => {}
        }
        Ok(true)
    }

    /// The expression an argument-less SQL helper returns, over the session
    /// alone, absent when its body is anything but `SELECT <expression>` or
    /// `RETURN <expression>`.
    fn inlined(
        &self,
        function: &'db DB::Function,
        scope: Scope<'_, 'db, DB>,
    ) -> Result<Option<Expr>, Error> {
        if !function
            .language()
            .is_some_and(|language| language.eq_ignore_ascii_case("sql"))
            || !function.accepts_argument_count(0)
        {
            return Ok(None);
        }
        let returned = match function.parsed_body(self.database) {
            Ok(ParsedBody::Return(expression) | ParsedBody::Expression(expression)) => {
                expression.into_owned()
            }
            Ok(ParsedBody::Statements(statements)) => {
                let [SqlStatement::Query(query)] = &*statements else {
                    return Ok(None);
                };
                let Some(projected) = projection(query) else {
                    return Ok(None);
                };
                projected.clone()
            }
            Ok(_) | Err(LookupError::FunctionBodyUnavailable { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let body = Scope {
            definer: match function.security_mode() {
                FunctionSecurity::Definer => function.owner(self.database)?,
                FunctionSecurity::Invoker => scope.definer,
            },
            ..scope
        };
        self.attributed(returned, &[], 0, body)
    }

    /// Whether a helper and every helper it calls read no table.
    fn reads_no_table(&self, function: &'db DB::Function) -> Result<bool, Error> {
        let mut pending = vec![function];
        let mut seen: Vec<&'db DB::Function> = Vec::new();
        while let Some(function) = pending.pop() {
            if function.origin(self.database) == CatalogOrigin::Builtin
                || seen.iter().any(|entered| ptr::eq(*entered, function))
            {
                continue;
            }
            seen.push(function);
            if !function.referenced_tables(self.database)?.is_empty() {
                return Ok(false);
            }
            pending.extend(function.referenced_functions(self.database)?);
        }
        Ok(true)
    }
}

/// The queries a walk met as the row set an `IN` compares with, and how
/// many of them it stands inside.
#[derive(Default)]
struct RowSets {
    met: Vec<*const Query>,
    inside: usize,
}

impl RowSets {
    fn meet(&mut self, query: &Query) {
        self.met.push(ptr::from_ref(query));
    }

    fn is_met(&self, query: &Query) -> bool {
        self.met.iter().any(|met| ptr::eq(*met, query))
    }

    fn enter(&mut self, query: &Query) {
        if self.is_met(query) {
            self.inside += 1;
        }
    }

    fn leave(&mut self, query: &Query) {
        if self.is_met(query) {
            self.inside -= 1;
        }
    }

    const fn outside(&self) -> bool {
        self.inside == 0
    }
}

/// Hands every expression of a conjunct to [`Walk::session`] after its
/// subexpressions, but for an `IN` comparing with a row set and the
/// expressions of the row set, breaking with the error the walk raises or
/// with `None` where the conjunct reads more than the item and the session.
struct Attributing<'a, 'i, 's, 'db, DB: DatabaseLike> {
    walk: &'a Walk<'db, DB>,
    items: &'a [Item<'i>],
    position: usize,
    scope: Scope<'s, 'db, DB>,
    row_sets: RowSets,
}

impl<DB: DatabaseLike> VisitorMut for Attributing<'_, '_, '_, '_, DB> {
    type Break = Option<Error>;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.row_sets.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.row_sets.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Self::Break> {
        if self.row_sets.outside()
            && let Expr::In {
                target: InTarget::Subquery(query),
                ..
            } = expression
        {
            match self.walk.row_set(query, self.scope) {
                Ok(true) => self.row_sets.meet(query),
                Ok(false) => return ControlFlow::Break(None),
                Err(error) => return ControlFlow::Break(Some(error)),
            }
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Self::Break> {
        if !self.row_sets.outside()
            || matches!(expression, Expr::In {
                target: InTarget::Subquery(query),
                ..
            } if self.row_sets.is_met(query))
        {
            return ControlFlow::Continue(());
        }
        match self
            .walk
            .session(expression, self.items, self.position, self.scope)
        {
            Ok(true) => ControlFlow::Continue(()),
            Ok(false) => ControlFlow::Break(None),
            Err(error) => ControlFlow::Break(Some(error)),
        }
    }
}

/// Collects the member columns attributed conditions name, outside the row
/// sets they compare with, which are the only subqueries attribution keeps
/// as the target of an `IN`.
struct MemberColumns<'r> {
    read: &'r mut Vec<String>,
    row_sets: RowSets,
}

impl Visitor for MemberColumns<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.row_sets.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.row_sets.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if !self.row_sets.outside() {
            return ControlFlow::Continue(());
        }
        match expression {
            Expr::In {
                target: InTarget::Subquery(query),
                ..
            } => self.row_sets.meet(query),
            Expr::Identifier(column) if !self.read.contains(&column.value) => {
                self.read.push(column.value.clone());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Visits every query and call, handing each to the walk.
struct Visiting<'v, 's, 'db, DB: DatabaseLike> {
    walk: &'v mut Walk<'db, DB>,
    scope: Scope<'s, 'db, DB>,
    ctes: &'v BTreeSet<String>,
}

impl<DB: DatabaseLike> Visitor for Visiting<'_, '_, '_, DB> {
    type Break = Error;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let mut selects = Vec::new();
        set_selects(&query.body, &mut selects);
        for select in selects {
            if let Err(error) = self.walk.select(select, self.scope, self.ctes) {
                return ControlFlow::Break(error);
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        self.walk.setting(expression);
        self.walk.compared(expression);
        self.walk.clock |= reads_clock(expression);
        if let Expr::Function(call) = expression
            && !acting_role_read(expression)
            && let Err(error) = self.walk.call(call, self.scope)
        {
            return ControlFlow::Break(error);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let Some(call) = WrittenCall::relation(factor)
            && let Err(error) = self.walk.call(call, self.scope)
        {
            return ControlFlow::Break(error);
        }
        ControlFlow::Continue(())
    }
}

impl<DB: DatabaseLike> Walk<'_, DB> {
    /// Records the setting `expression` reads when it calls
    /// `current_setting`, or every setting when the name is not written in
    /// place.
    fn setting(&mut self, expression: &Expr) {
        match setting_read(expression) {
            Some(SettingRead::Named(name)) if self.depth == 0 => {
                self.written.insert(name.to_ascii_lowercase());
            }
            Some(SettingRead::Named(name)) => {
                self.settings.insert(name.to_ascii_lowercase());
            }
            Some(SettingRead::Computed) => self.every_setting = true,
            None => {}
        }
    }

    /// Records the values `expression` hands the planner, as [`planned`]
    /// lists them.
    fn compared(&mut self, expression: &Expr) {
        let mut pairs: Vec<(&Expr, &Expr)> = Vec::new();
        match expression {
            Expr::BinaryOp { left, op, right }
                if !matches!(
                    op,
                    BinaryOperator::And | BinaryOperator::Or | BinaryOperator::Xor
                ) =>
            {
                pairs.push((left, right));
            }
            Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right)
            | Expr::AnyOp { left, right, .. }
            | Expr::AllOp { left, right, .. } => pairs.push((left, right)),
            Expr::Like { expr, pattern, .. }
            | Expr::ILike { expr, pattern, .. }
            | Expr::SimilarTo { expr, pattern, .. } => pairs.push((expr, pattern)),
            Expr::In {
                expr,
                target: InTarget::List(list),
                ..
            } => pairs.extend(list.iter().map(|item| (&**expr, item))),
            Expr::Between {
                expr, low, high, ..
            } => pairs.extend([(&**expr, &**low), (&**expr, &**high)]),
            Expr::Function(call) => {
                if let FunctionArguments::List(list) = &call.args {
                    for argument in &list.args {
                        if let FunctionArg::Unnamed(FunctionArgExpr::Expr(argument))
                        | FunctionArg::Named {
                            arg: FunctionArgExpr::Expr(argument),
                            ..
                        } = argument
                            && computed(argument)
                        {
                            self.planned.push(argument.clone());
                        }
                    }
                }
            }
            _ => {}
        }
        for (one, other) in pairs {
            for (column, value) in [(one, other), (other, one)] {
                if names_column(column) && computed(value) {
                    self.planned.push(value.clone());
                }
            }
        }
    }
}

/// Whether `expression` names a column anywhere.
fn names_column(expression: &Expr) -> bool {
    walk_expressions(expression, |expression| {
        if matches!(
            expression,
            Expr::Identifier(_) | Expr::CompoundIdentifier(_)
        ) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

/// Whether `expression` computes a value from the session alone, naming no
/// column, parameter or subquery and being no bare literal.
fn computed(expression: &Expr) -> bool {
    !matches!(expression, Expr::Value(_))
        && walk_expressions(expression, |expression| match expression {
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Subquery(_)
            | Expr::Exists { .. }
            | Expr::In {
                target: InTarget::Subquery(_) | InTarget::Table { .. },
                ..
            } => ControlFlow::Break(()),
            Expr::Value(value) if matches!(value.value, Value::Placeholder(_)) => {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        })
        .is_continue()
}

/// What a `current_setting` call reads.
pub(crate) enum SettingRead<'a> {
    /// The setting named in place, as written.
    Named(&'a str),
    /// A setting whose name the call computes.
    Computed,
}

/// What `expression` reads when it calls `current_setting`.
pub(crate) fn setting_read(expression: &Expr) -> Option<SettingRead<'_>> {
    let Expr::Function(function) = expression else {
        return None;
    };
    let called = match function.name.0.as_slice() {
        [name] => name,
        [schema, name]
            if schema
                .as_ident()
                .is_some_and(|schema| schema.value.eq_ignore_ascii_case("pg_catalog")) =>
        {
            name
        }
        _ => return None,
    };
    if !called
        .as_ident()
        .is_some_and(|name| name.value.eq_ignore_ascii_case("current_setting"))
    {
        return None;
    }
    let name = match &function.args {
        FunctionArguments::List(list) => match list.args.first() {
            Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(name))) => literal(name),
            _ => None,
        },
        _ => None,
    };
    Some(name.map_or(SettingRead::Computed, SettingRead::Named))
}

/// Whether `expression` calls a function answering the current date or time.
fn reads_clock(expression: &Expr) -> bool {
    let Expr::Function(function) = expression else {
        return false;
    };
    let called = match function.name.0.as_slice() {
        [name] => name,
        [schema, name]
            if schema
                .as_ident()
                .is_some_and(|schema| schema.value.eq_ignore_ascii_case("pg_catalog")) =>
        {
            name
        }
        _ => return false,
    };
    called.as_ident().is_some_and(|name| {
        [
            "now",
            "current_timestamp",
            "current_date",
            "current_time",
            "localtime",
            "localtimestamp",
            "clock_timestamp",
            "statement_timestamp",
            "transaction_timestamp",
            "timeofday",
        ]
        .iter()
        .any(|clock| name.value.eq_ignore_ascii_case(clock))
    })
}

/// The text of a string literal, bare or cast to `text`.
fn literal(expression: &Expr) -> Option<&str> {
    match expression {
        Expr::Value(value) => match &value.value {
            Value::SingleQuotedString(text) => Some(text),
            _ => None,
        },
        Expr::Cast {
            expr,
            data_type: DataType::Text,
            format: None,
            ..
        }
        | Expr::Nested(expr) => literal(expr),
        _ => None,
    }
}

/// The selects a set expression combines, not entering nested queries, which
/// the visitor reaches on its own.
fn set_selects<'q>(body: &'q SetExpr, selects: &mut Vec<&'q Select>) {
    match body {
        SetExpr::Select(select) => selects.push(select),
        SetExpr::SetOperation { left, right, .. } => {
            set_selects(left, selects);
            set_selects(right, selects);
        }
        _ => {}
    }
}

/// Every name a `WITH` clause binds anywhere inside `node`.
fn cte_names<N: walk::Walk + ?Sized>(node: &N) -> BTreeSet<String> {
    struct Names(BTreeSet<String>);

    impl Visitor for Names {
        type Break = ();

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
            if let Some(with) = &query.with {
                for cte in &with.cte_tables {
                    self.0
                        .insert(stored_ident_name(&cte.alias.name).into_owned());
                }
            }
            ControlFlow::Continue(())
        }
    }

    let mut names = Names(BTreeSet::new());
    let _ = walk(node, &mut names);
    names.0
}

/// Every top-level conjunct of `expression`.
pub(crate) fn conjuncts<'e>(expression: &'e Expr, into: &mut Vec<&'e Expr>) {
    match expression {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            conjuncts(left, into);
            conjuncts(right, into);
        }
        Expr::Nested(inner) => conjuncts(inner, into),
        _ => into.push(expression),
    }
}

/// One `FROM` item with the `ON` conjuncts that filter it alone.
struct Factor<'f> {
    relation: &'f TableFactor,
    own: Vec<&'f Expr>,
    /// Whether an outer join pads the item with `NULL` where it matches
    /// nothing.
    nullable: bool,
}

/// The `FROM` items of one list entry, the conjuncts of inner joins going to
/// every item and those of a left join to the item it joins.
fn flatten<'f>(
    from: &'f TableWithJoins,
    factors: &mut Vec<Factor<'f>>,
    shared: &mut Vec<&'f Expr>,
) {
    let start = factors.len();
    factor(&from.relation, factors);
    for join in &from.joins {
        let mut own = Vec::new();
        let (preceding, joined) = match &join.join_operator {
            JoinOperator::Join(JoinConstraint::On(on))
            | JoinOperator::Inner(JoinConstraint::On(on)) => {
                conjuncts(on, shared);
                (false, false)
            }
            JoinOperator::Left(constraint) | JoinOperator::LeftOuter(constraint) => {
                if let JoinConstraint::On(on) = constraint {
                    conjuncts(on, &mut own);
                }
                (false, true)
            }
            JoinOperator::Right(_) | JoinOperator::RightOuter(_) => (true, false),
            JoinOperator::FullOuter(_) => (true, true),
            JoinOperator::OuterApply => (false, true),
            _ => (false, false),
        };
        let first = factors.len();
        factor(&join.relation, factors);
        if preceding {
            for each in &mut factors[start..first] {
                each.nullable = true;
            }
        }
        if joined {
            for each in &mut factors[first..] {
                each.nullable = true;
            }
        }
        if let Some(each) = factors.get_mut(first) {
            each.own.extend(own);
        }
    }
}

/// One `FROM` item, a parenthesised join entering its items with none of
/// its `ON` conjuncts.
fn factor<'f>(relation: &'f TableFactor, factors: &mut Vec<Factor<'f>>) {
    if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = relation
    {
        flatten(table_with_joins, factors, &mut Vec::new());
    } else {
        factors.push(Factor {
            relation,
            own: Vec::new(),
            nullable: false,
        });
    }
}

/// How a `FROM` item's columns are told apart.
fn item<'a, DB: DatabaseLike>(
    database: &'a DB,
    factor: &'a TableFactor,
    relation: Option<Relation<'a, DB>>,
) -> Result<Item<'a>, Error> {
    let alias = match factor {
        TableFactor::Table { alias, .. }
        | TableFactor::Derived { alias, .. }
        | TableFactor::Function { alias, .. }
        | TableFactor::UNNEST { alias, .. } => alias.as_ref(),
        _ => None,
    };
    let name = match factor {
        TableFactor::Table { name, .. } | TableFactor::Function { name, .. } => name
            .0
            .last()
            .and_then(ObjectNamePart::as_ident)
            .map(stored_ident_name),
        _ => None,
    };
    let columns = match relation {
        Some(Relation::Table(table)) => Some(
            table
                .columns(database)?
                .map(ColumnLike::stored_column_name)
                .collect(),
        ),
        _ => None,
    };
    Ok(Item {
        qualifier: alias.map(|alias| &alias.name),
        name,
        columns,
    })
}

/// The stored name of the column `name` reaches in `items[position]`, absent
/// when it reaches another item, an outer query, an argument or nothing the
/// walk can tell.
fn column_of(
    items: &[Item<'_>],
    position: usize,
    qualifier: Option<&Ident>,
    name: &Ident,
) -> Option<String> {
    let item = items.get(position)?;
    let columns = item.columns.as_ref()?;
    let wanted = stored_ident_name(name);
    let column = columns.iter().find(|column| **column == wanted)?;
    if let Some(qualifier) = qualifier {
        let wanted = stored_ident_name(qualifier);
        let names_item = match item.qualifier {
            Some(alias) => stored_ident_name(alias) == wanted,
            None => item.name.as_ref().is_some_and(|name| *name == wanted),
        };
        names_item.then(|| String::from(column.as_ref()))
    } else {
        let elsewhere = items.iter().enumerate().any(|(other, item)| {
            other != position
                && item
                    .columns
                    .as_ref()
                    .is_none_or(|columns| columns.contains(column))
        });
        (!elsewhere).then(|| String::from(column.as_ref()))
    }
}

/// The expression a `SELECT` with no `FROM` returns, absent for any other
/// query.
fn projection(query: &Query) -> Option<&Expr> {
    if query.with.is_some() || query.order_by.is_some() || query.limit_clause.is_some() {
        return None;
    }
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    if !select.from.is_empty() || select.selection.is_some() || select.having.is_some() {
        return None;
    }
    match select.projection.as_slice() {
        [
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias {
                expr: expression, ..
            },
        ] => Some(expression),
        _ => None,
    }
}

/// Whether `item` returns a column of the rows the call `name` writes in a
/// `FROM` returns, as `*`, a name `alias` lists or a name qualified by the
/// alias or, without one, by the call's name.
fn returned(item: &SelectItem, name: &ObjectName, alias: Option<&TableAlias>) -> bool {
    match item {
        SelectItem::Wildcard(options) => *options == WildcardAdditionalOptions::default(),
        SelectItem::UnnamedExpr(Expr::Identifier(column)) => {
            let column = stored_ident_name(column);
            alias.is_some_and(|alias| {
                alias
                    .columns
                    .iter()
                    .any(|listed| stored_ident_name(&listed.name) == column)
            })
        }
        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => {
            let [qualifier, _] = parts.as_slice() else {
                return false;
            };
            let qualifier = stored_ident_name(qualifier);
            match alias {
                Some(alias) => stored_ident_name(&alias.name) == qualifier,
                None => name
                    .0
                    .last()
                    .and_then(ObjectNamePart::as_ident)
                    .is_some_and(|called| stored_ident_name(called) == qualifier),
            }
        }
        _ => false,
    }
}

/// [`projection`] borrowed mutably.
fn projection_mut(query: &mut Query) -> Option<&mut Expr> {
    projection(query)?;
    let SetExpr::Select(select) = query.body.as_mut() else {
        return None;
    };
    match select.projection.first_mut()? {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias {
            expr: expression, ..
        } => Some(expression),
        _ => None,
    }
}

/// Whether a call passes no argument.
fn no_arguments(arguments: &FunctionArguments) -> bool {
    match arguments {
        FunctionArguments::None => true,
        FunctionArguments::List(list) => list.args.is_empty(),
        FunctionArguments::Subquery(_) => false,
    }
}

/// The conjunction of `conjuncts`, absent when there is none.
fn conjunction(conjuncts: &[Expr]) -> Option<String> {
    let mut rendered = conjuncts.iter().map(|conjunct| format!("({conjunct})"));
    let first = rendered.next()?;
    Some(rendered.fold(first, |conjunction, conjunct| {
        format!("{conjunction} AND {conjunct}")
    }))
}

/// The name a relation reference names, absent for a name built at run time
/// or of more than two parts.
pub(crate) fn target(name: &ObjectName) -> Option<TargetName<'_>> {
    match name.0.as_slice() {
        [table] => {
            let table = table.as_ident()?;
            Some(TargetName::new(&table.value, table.quote_style.is_some()))
        }
        [schema, table] => {
            let (schema, table) = (schema.as_ident()?, table.as_ident()?);
            Some(
                TargetName::new(&table.value, table.quote_style.is_some())
                    .with_schema(&schema.value, schema.quote_style.is_some()),
            )
        }
        _ => None,
    }
}

/// A membership filter on a table, which admits a row when some row of the
/// member table holds the row's values in its paired columns and meets the
/// member read's relevance, and, when the term has dependencies, passes the
/// member table's policies that read them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Term {
    member: Read,
    pairs: Vec<(String, String)>,
    /// The acting role, as `SET ROLE` names it.
    role: String,
    #[cfg_attr(feature = "serde", serde(with = "crate::persisted::listed"))]
    conditions: Vec<Expr>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    dependencies: Vec<Read>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "core::ops::Not::not")
    )]
    reads_clock: bool,
}

impl Term {
    /// The read of the member table, whose relevance holds every condition
    /// on the member row beside the pairs.
    #[must_use]
    pub fn member(&self) -> &Read {
        &self.member
    }

    /// Each column of the filtered table with the member column it must
    /// equal, both by the name PostgreSQL stores.
    #[must_use]
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Every read the member table's `SELECT` policies make for the acting
    /// role, as [`reads`] lists them, when some part of those policies reads
    /// more than the member row and the session and so is not in the member
    /// read's relevance, and empty when the relevance is the whole filter on
    /// the member rows.
    #[must_use]
    pub fn dependencies(&self) -> &[Read] {
        &self.dependencies
    }

    /// Whether the member read's relevance or the walk behind the
    /// dependencies reads the current date or time, through the helpers they
    /// call too, or enters a helper body that is not SQL or has no text and
    /// so may.
    #[must_use]
    pub const fn reads_clock(&self) -> bool {
        self.reads_clock
    }

    /// Each condition of the member row that compares a member column with
    /// a setting `deployment` declares, such as the caller or a set of
    /// subjects, in the order the filter writes them.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when the role is not declared in `database`, a
    /// condition reads a setting in a way `deployment` does not admit, or the
    /// schema cannot answer.
    pub fn comparisons<'db, DB: DatabaseLike>(
        &self,
        database: &'db DB,
        deployment: &'db Deployment,
    ) -> Result<Vec<SettingComparison<'db, DB>>, Error> {
        let role = database
            .role(&self.role)
            .ok_or_else(|| Error::UndeclaredRole(self.role.clone()))?;
        let member = self.member.resolved(database)?;
        let mut compared = Vec::new();
        for condition in &self.conditions {
            if let Some(comparison) =
                member.setting_comparison(database, deployment, role, condition)?
            {
                compared.push(comparison);
            }
        }
        Ok(compared)
    }
}

/// Describes `expression`, a filter on `table` read when `role` acts, written
/// `columns IN (SELECT member_columns FROM member WHERE …)` or
/// `EXISTS (SELECT … FROM member WHERE member.column = table.column AND …)`.
///
/// Every condition of the subquery other than the pairs must read only the
/// member row and the session. The parts of the member table's policies for
/// `role` that read only the member row and the session join the member
/// read's relevance, and when any other part filters the member rows, the
/// tables the policies read become the term's dependencies.
///
/// # Errors
///
/// Returns [`Error::NotATerm`] for any other expression, when the member
/// table's policies recurse, or when a part left out of the relevance reads
/// no table, and an [`Error`] when the role is not declared, a read of the
/// member policies cannot be followed or the schema cannot answer.
pub fn term<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    expression: &Expr,
    role: &str,
) -> Result<Term, Error> {
    let role_name = role;
    let role = database
        .role(role)
        .ok_or_else(|| Error::UndeclaredRole(role.into()))?;
    let (outer, select, from) = membership(expression)?;
    let mut walk = Walk {
        database,
        reads: Vec::new(),
        reached: Vec::new(),
        entered: Vec::new(),
        settings: BTreeSet::new(),
        written: BTreeSet::new(),
        every_setting: false,
        planned: Vec::new(),
        clock: false,
        depth: 0,
    };
    let scope = Scope {
        reader: ActingRole::Declared(role),
        definer: None,
        path: None,
    };
    let relation = walk.relation(from, scope, &BTreeSet::new())?;
    let Some(Relation::Table(member)) = relation else {
        return Err(Error::NotATerm("the subquery reads no table"));
    };
    let naming = Naming {
        table: table.stored_table_name(),
        columns: table
            .columns(database)?
            .map(ColumnLike::stored_column_name)
            .collect(),
        items: [item(database, from, relation)?],
    };
    let mut pairs = Vec::new();
    if let Some(outer) = outer {
        let written: Vec<&Expr> = match outer {
            Expr::Tuple(columns) => columns.iter().collect(),
            column => vec![column],
        };
        if written.len() != select.projection.len() {
            return Err(Error::NotATerm(
                "the subquery returns another number of columns",
            ));
        }
        for (outer, projected) in written.into_iter().zip(&select.projection) {
            let (Some(outer), SelectItem::UnnamedExpr(projected)) =
                (naming.outer(outer, false), projected)
            else {
                return Err(Error::NotATerm("a compared value is no column"));
            };
            let Some(member) = naming.member(projected) else {
                return Err(Error::NotATerm("a returned value is no member column"));
            };
            pairs.push((outer, member));
        }
    }
    let mut written = Vec::new();
    if let Some(selection) = &select.selection {
        conjuncts(selection, &mut written);
    }
    let mut relevant = Vec::new();
    for conjunct in written {
        if let Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } = conjunct
        {
            let paired = match (naming.member(left), naming.outer(right, true)) {
                (Some(member), Some(outer)) => Some((outer, member)),
                _ => naming.outer(left, true).zip(naming.member(right)),
            };
            if let Some(pair) = paired {
                pairs.push(pair);
                continue;
            }
        }
        let Some(conjunct) = walk.attributed(conjunct.clone(), &naming.items, 0, scope)? else {
            return Err(Error::NotATerm(
                "a condition reads more than the member row and the session",
            ));
        };
        relevant.push(conjunct);
    }
    if pairs.is_empty() {
        return Err(Error::NotATerm("no member column is paired with a column"));
    }
    let (dependencies, reads_clock) =
        walk.member_gates(member, role, &naming.items, scope, &pairs, &mut relevant)?;
    Ok(Term {
        member: Read::of(member, conjunction(&relevant)),
        pairs,
        role: role_name.to_owned(),
        conditions: relevant,
        dependencies,
        reads_clock,
    })
}

/// The column list a membership filter compares, absent for `EXISTS`, with
/// the subquery's `SELECT` and the one relation it reads.
fn membership(expression: &Expr) -> Result<(Option<&Expr>, &Select, &TableFactor), Error> {
    let mut expression = expression;
    while let Expr::Nested(inner) = expression {
        expression = inner;
    }
    let (outer, query) = match expression {
        Expr::In {
            expr,
            target: InTarget::Subquery(query),
            negated: false,
            ..
        } => (Some(expr.as_ref()), query),
        Expr::Exists {
            subquery,
            negated: false,
        } => (None, subquery),
        _ => {
            return Err(Error::NotATerm(
                "neither `IN (SELECT …)` nor `EXISTS (SELECT …)`",
            ));
        }
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        return Err(Error::NotATerm("the subquery combines several queries"));
    };
    if query.with.is_some()
        || query.limit_clause.is_some()
        || query.fetch.is_some()
        || select.having.is_some()
        || !matches!(&select.group_by, GroupByExpr::Expressions(grouped, _) if grouped.is_empty())
    {
        return Err(Error::NotATerm(
            "the subquery groups, limits or names a `WITH` query",
        ));
    }
    let [from] = select.from.as_slice() else {
        return Err(Error::NotATerm(
            "the subquery reads other than one relation",
        ));
    };
    if !from.joins.is_empty() {
        return Err(Error::NotATerm("the subquery joins"));
    }
    Ok((outer, select, &from.relation))
}

/// The columns of the filtered table and of the member table a membership
/// filter names.
struct Naming<'a> {
    table: Cow<'a, str>,
    columns: Vec<Cow<'a, str>>,
    items: [Item<'a>; 1],
}

impl Naming<'_> {
    /// The filtered table's column `expression` names, read `inside` the
    /// subquery where a bare name reaches the member table first.
    fn outer(&self, expression: &Expr, inside: bool) -> Option<String> {
        let (qualifier, name) = match expression {
            Expr::Identifier(name) => (None, name),
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [.., qualifier, name] => (Some(qualifier), name),
                _ => return None,
            },
            _ => return None,
        };
        let wanted = stored_ident_name(name);
        let column = self.columns.iter().find(|column| **column == wanted)?;
        let shadowed = inside && column_of(&self.items, 0, qualifier, name).is_some();
        let names_table =
            qualifier.is_none_or(|qualifier| stored_ident_name(qualifier) == self.table);
        (names_table && !shadowed).then(|| String::from(column.as_ref()))
    }

    /// The member table's column `expression` names.
    fn member(&self, expression: &Expr) -> Option<String> {
        match expression {
            Expr::Identifier(name) => column_of(&self.items, 0, None, name),
            Expr::CompoundIdentifier(parts) => match parts.as_slice() {
                [.., qualifier, name] => column_of(&self.items, 0, Some(qualifier), name),
                _ => None,
            },
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec};
    use core::fmt::Write as _;

    use sqlparser::{ast::DataType, dialect::PostgreSqlDialect, parser::Parser};

    use super::*;

    const SCHEMA: &str = "
        CREATE ROLE app;
        CREATE ROLE helper_owner BYPASSRLS;
        CREATE TABLE blocks (user_id TEXT);
        CREATE TABLE members (team TEXT, user_id TEXT, active BOOLEAN);
        CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
        CREATE TABLE notes (id INT PRIMARY KEY, team TEXT);
        CREATE TABLE posts (id INT PRIMARY KEY, team TEXT);
        GRANT SELECT ON blocks, members, docs, notes, posts TO app;
        CREATE FUNCTION caller_id() RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER
            AS $$ SELECT NULLIF(current_setting('app.user_id', true), '') $$;
        CREATE FUNCTION member_teams() RETURNS SETOF TEXT LANGUAGE sql STABLE SECURITY DEFINER
            AS $$ SELECT m.team FROM members m WHERE m.user_id = (SELECT caller_id()) AND m.active $$;
        ALTER FUNCTION caller_id() OWNER TO helper_owner;
        ALTER FUNCTION member_teams() OWNER TO helper_owner;
        ALTER TABLE members ENABLE ROW LEVEL SECURITY;
        ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE posts ENABLE ROW LEVEL SECURITY;
        CREATE POLICY unblocked ON members
            USING (NOT EXISTS (SELECT 1 FROM blocks b WHERE b.user_id = members.user_id));
        CREATE POLICY team ON docs USING (EXISTS (SELECT 1 FROM members m
            WHERE m.team = docs.team AND m.user_id = current_setting('app.user_id', true)));
        CREATE POLICY team ON notes USING (team IN (SELECT * FROM member_teams()));
        CREATE POLICY team ON posts USING (team IN (SELECT team FROM members)
            OR id IN (SELECT d.id FROM docs d JOIN members m ON m.team = d.team));
    ";

    const SELECT: Statement<'static> = Statement::Select { columns: &[] };

    fn database() -> ParserDB {
        ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("the schema parses")
    }

    fn deployment() -> Deployment {
        Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
                    .expect("a caller setting"),
            ],
        )
        .expect("a deployment")
    }

    fn table<'d>(database: &'d ParserDB, name: &str) -> &'d <ParserDB as DatabaseLike>::Table {
        database
            .tables()
            .find(|table| table.table_name() == name)
            .expect("the table exists")
    }

    fn caller(user: &str) -> Request {
        Request {
            role: "app".into(),
            settings: BTreeMap::from([("app.user_id".into(), user.into())]),
        }
    }

    fn member(user: &str, active: &str) -> Image {
        [
            ("team".into(), Some("red".into())),
            ("user_id".into(), Some(user.into())),
            ("active".into(), Some(active.into())),
        ]
        .into_iter()
        .collect()
    }

    fn read_of<'r>(reads: &'r Reads, name: &str) -> Vec<&'r Read> {
        reads
            .reads()
            .iter()
            .filter(|read| read.name() == name)
            .collect()
    }

    fn filter(sql: &str) -> Expr {
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("the filter parses")
    }

    #[test]
    fn a_member_row_concerns_only_the_caller_it_names() {
        let database = database();
        let reads = reads(&database, table(&database, "docs"), SELECT, "app").expect("reads");
        let [members] = read_of(&reads, "members")[..] else {
            panic!("one read of members in {reads:?}");
        };
        let row = member("alice", "true");
        let concerns = |user| {
            members
                .concerns(&database, &deployment(), &caller(user), &row)
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
    }

    #[test]
    fn the_policies_of_a_read_table_are_read_too() {
        let database = database();
        let reads = reads(&database, table(&database, "docs"), SELECT, "app").expect("reads");
        let [blocks] = read_of(&reads, "blocks")[..] else {
            panic!("one read of blocks in {reads:?}");
        };
        assert_eq!(blocks.relevance(), None);
    }

    #[test]
    fn a_definer_helper_reads_its_tables_as_its_owner_with_its_conditions() {
        let database = database();
        let reads = reads(&database, table(&database, "notes"), SELECT, "app").expect("reads");
        let [members] = read_of(&reads, "members")[..] else {
            panic!("one read of members in {reads:?}");
        };
        // The owner bypasses the policy on members, so blocks is never read.
        assert!(read_of(&reads, "blocks").is_empty(), "{reads:?}");
        let concerns = |user, active| {
            members
                .concerns(
                    &database,
                    &deployment(),
                    &caller(user),
                    &member("alice", active),
                )
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice", "true"));
        assert!(!concerns("bob", "true"), "{:?}", members.relevance());
        assert!(!concerns("alice", "false"));
    }

    #[test]
    fn an_unfiltered_read_concerns_everyone() {
        let database = database();
        let reads = reads(&database, table(&database, "posts"), SELECT, "app").expect("reads");
        let concerned = read_of(&reads, "members").into_iter().any(|read| {
            read.relevance().is_none()
                && read
                    .concerns(
                        &database,
                        &deployment(),
                        &caller("bob"),
                        &member("alice", "true"),
                    )
                    .expect("the relevance evaluates")
        });
        assert!(concerned, "{reads:?}");
        assert!(!read_of(&reads, "docs").is_empty(), "{reads:?}");
    }

    #[test]
    fn a_read_answers_after_the_schema_the_walk_borrowed_has_moved() {
        let database = database();
        let listed = reads(&database, table(&database, "docs"), SELECT, "app").expect("reads");
        let moved = database;
        let [members] = read_of(&listed, "members")[..] else {
            panic!("one read of members in {listed:?}");
        };
        assert_eq!(members.schema(), None);
        assert_eq!(
            members.table(&moved).map(TableLike::table_name),
            Some("members")
        );
        let concerns = |user| {
            members
                .concerns(
                    &moved,
                    &deployment(),
                    &caller(user),
                    &member("alice", "true"),
                )
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
    }

    #[test]
    fn a_read_of_a_table_the_schema_no_longer_holds_is_unresolved() {
        let database = database();
        let listed = reads(&database, table(&database, "docs"), SELECT, "app").expect("reads");
        let [members] = read_of(&listed, "members")[..] else {
            panic!("one read of members in {listed:?}");
        };
        let without = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app; CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);",
        )
        .expect("the schema parses");
        assert!(members.table(&without).is_none());
        let answer = members.concerns(
            &without,
            &deployment(),
            &caller("alice"),
            &member("alice", "true"),
        );
        assert!(
            matches!(&answer, Err(Error::UnresolvedRelation(name)) if name == "members"),
            "{answer:?}"
        );
    }

    #[test]
    fn a_read_names_and_resolves_its_table_as_postgresql_stores_it() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE SCHEMA Crm;
             CREATE TABLE Crm.Members (team TEXT, user_id TEXT);
             CREATE TABLE \"Docs\" (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON Crm.Members, \"Docs\" TO app;
             ALTER TABLE \"Docs\" ENABLE ROW LEVEL SECURITY;
             CREATE POLICY team ON \"Docs\" USING (team IN (SELECT m.team FROM crm.members m
                 WHERE m.user_id = current_setting('app.user_id', true)));",
        )
        .expect("the schema parses");
        let listed = reads(&database, table(&database, "Docs"), SELECT, "app").expect("reads");
        let [members] = listed.reads() else {
            panic!("one read in {listed:?}");
        };
        assert_eq!((members.schema(), members.name()), (Some("crm"), "members"));
        assert_eq!(
            members.table(&database).map(TableLike::table_name),
            Some("Members")
        );
        let row: Image = [
            ("team".into(), Some("red".into())),
            ("user_id".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let concerns = |user| {
            members
                .concerns(&database, &deployment(), &caller(user), &row)
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
    }

    #[test]
    fn an_exists_or_in_filter_over_an_unguarded_table_is_described() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE members (team TEXT, user_id TEXT);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON members, docs TO app;",
        )
        .expect("the schema parses");
        let docs = table(&database, "docs");
        let described = term(
            &database,
            docs,
            &filter(
                "EXISTS (SELECT 1 FROM members m WHERE m.team = docs.team \
                 AND m.user_id = current_setting('app.user_id', true))",
            ),
            "app",
        )
        .expect("a membership filter");
        assert_eq!(described.member().name(), "members");
        assert_eq!(described.pairs(), [("team".into(), "team".into())]);
        let row: Image = [
            ("team".into(), Some("red".into())),
            ("user_id".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let concerns = |user| {
            described
                .member()
                .concerns(&database, &deployment(), &caller(user), &row)
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
        let described = term(
            &database,
            docs,
            &filter(
                "team IN (SELECT team FROM members WHERE user_id = current_setting('app.user_id'))",
            ),
            "app",
        )
        .expect("a membership filter");
        assert_eq!(described.pairs(), [("team".into(), "team".into())]);
    }

    #[test]
    fn filters_reading_more_than_an_unguarded_member_row_are_refused() {
        let database = database();
        let docs = table(&database, "docs");
        for written in [
            "team IN (SELECT b.user_id FROM blocks b JOIN members m ON true)",
            "id IN (SELECT 1 FROM blocks)",
            "team = 'red'",
        ] {
            let described = term(&database, docs, &filter(written), "app");
            assert!(
                matches!(described, Err(Error::NotATerm(_))),
                "{written}: {described:?}"
            );
        }
    }

    #[test]
    fn a_term_lists_the_tables_the_member_policies_read_as_its_dependencies() {
        let database = database();
        let docs = table(&database, "docs");
        let described = term(
            &database,
            docs,
            &filter(
                "EXISTS (SELECT 1 FROM members m WHERE m.team = docs.team \
                 AND m.user_id = current_setting('app.user_id', true))",
            ),
            "app",
        )
        .expect("a membership filter");
        let names: Vec<&str> = described.dependencies().iter().map(Read::name).collect();
        assert_eq!(names, ["blocks"]);
        assert_eq!(
            described.dependencies(),
            reads(&database, table(&database, "members"), SELECT, "app")
                .expect("reads")
                .reads()
        );
        let concerns = |user| {
            described
                .member()
                .concerns(
                    &database,
                    &deployment(),
                    &caller(user),
                    &member("alice", "true"),
                )
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
        let unguarded = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE members (team TEXT, user_id TEXT);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON members, docs TO app;",
        )
        .expect("the schema parses");
        let described = term(
            &unguarded,
            table(&unguarded, "docs"),
            &filter("team IN (SELECT team FROM members)"),
            "app",
        )
        .expect("a membership filter");
        assert_eq!(described.dependencies(), []);
    }

    #[test]
    fn a_term_follows_a_definer_helper_in_a_member_policy_and_keeps_the_rest_of_its_gate() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE ROLE keeper;
             CREATE TABLE organizations (id INT PRIMARY KEY, blocked BOOLEAN NOT NULL);
             CREATE TABLE memberships (organization_id INT, user_id TEXT);
             CREATE TABLE team_members (organization_id INT, team TEXT, user_id TEXT,
                 active BOOLEAN);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON organizations, memberships, team_members, docs TO app, keeper;
             CREATE FUNCTION member_organizations() RETURNS SETOF INT LANGUAGE sql STABLE
                 SECURITY DEFINER AS $$ SELECT m.organization_id FROM memberships m
                 WHERE m.user_id = current_setting('app.user_id', true) $$;
             ALTER FUNCTION member_organizations() OWNER TO keeper;
             ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
             CREATE POLICY unblocked ON memberships TO keeper USING (organization_id IN
                 (SELECT o.id FROM organizations o WHERE NOT o.blocked));
             ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
             CREATE POLICY of_my_organizations ON team_members FOR SELECT TO app
                 USING (organization_id IN (SELECT * FROM member_organizations()));
             CREATE POLICY active ON team_members AS RESTRICTIVE FOR SELECT TO app
                 USING (active);",
        )
        .expect("the schema parses");
        let described = term(
            &database,
            table(&database, "docs"),
            &filter(
                "team IN (SELECT team FROM team_members \
                 WHERE user_id = current_setting('app.user_id', true))",
            ),
            "app",
        )
        .expect("a membership filter");
        let names: Vec<&str> = described.dependencies().iter().map(Read::name).collect();
        assert_eq!(names, ["memberships", "organizations"]);
        let row = |active: &str| -> Image {
            [
                ("organization_id".into(), Some("1".into())),
                ("team".into(), Some("red".into())),
                ("user_id".into(), Some("alice".into())),
                ("active".into(), Some(active.into())),
            ]
            .into_iter()
            .collect()
        };
        let concerns = |user, active| {
            described
                .member()
                .concerns(&database, &deployment(), &caller(user), &row(active))
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice", "true"));
        assert!(!concerns("alice", "false"));
        assert!(!concerns("bob", "true"));
        let deployment = deployment();
        let compared = described
            .comparisons(&database, &deployment)
            .expect("the member row is read");
        assert_eq!(compared.len(), 1);
    }

    #[test]
    fn a_term_reports_whether_its_member_policies_read_the_clock() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE blocks (team TEXT, expires_at TIMESTAMPTZ);
             CREATE TABLE teams (team TEXT);
             CREATE TABLE members (team TEXT, user_id TEXT, expires_at TIMESTAMPTZ);
             CREATE TABLE stamped (team TEXT, user_id TEXT, expires_at TIMESTAMPTZ);
             CREATE TABLE blocked (team TEXT, user_id TEXT);
             CREATE TABLE listed (team TEXT, user_id TEXT);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON blocks, teams, members, stamped, blocked, listed, docs TO app;
             CREATE FUNCTION blocking() RETURNS SETOF TEXT LANGUAGE sql STABLE
                 AS $$ SELECT b.team FROM blocks b WHERE b.expires_at > now() $$;
             ALTER TABLE members ENABLE ROW LEVEL SECURITY;
             ALTER TABLE stamped ENABLE ROW LEVEL SECURITY;
             ALTER TABLE blocked ENABLE ROW LEVEL SECURITY;
             ALTER TABLE listed ENABLE ROW LEVEL SECURITY;
             CREATE POLICY current ON members USING (expires_at > now());
             CREATE POLICY current ON stamped USING (expires_at > CURRENT_TIMESTAMP);
             CREATE POLICY unblocked ON blocked USING (NOT (team IN (SELECT * FROM blocking())));
             CREATE POLICY listed ON listed USING (team IN (SELECT t.team FROM teams t));",
        )
        .expect("the schema parses");
        let described = |member: &str| {
            let described = term(
                &database,
                table(&database, "docs"),
                &filter(&format!(
                    "team IN (SELECT team FROM {member} \
                     WHERE user_id = current_setting('app.user_id', true))"
                )),
                "app",
            )
            .unwrap_or_else(|error| panic!("{member}: {error:?}"));
            let names: Vec<String> = described
                .dependencies()
                .iter()
                .map(|read| read.name().to_owned())
                .collect();
            (names, described.reads_clock())
        };
        assert_eq!(described("members"), (vec![], true));
        assert_eq!(described("stamped"), (vec![], true));
        assert_eq!(described("blocked"), (vec!["blocks".to_owned()], true));
        assert_eq!(described("listed"), (vec!["teams".to_owned()], false));
        let unread = term(
            &database,
            table(&database, "docs"),
            &filter("team IN (SELECT team FROM teams)"),
            "app",
        )
        .expect("a membership filter");
        assert!(!unread.reads_clock());
    }

    #[test]
    fn a_member_policy_left_out_of_the_relevance_and_reading_no_table_is_refused() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE members (team TEXT, user_id TEXT);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON members, docs TO app;
             ALTER TABLE members ENABLE ROW LEVEL SECURITY;
             CREATE POLICY opaque ON members USING (EXISTS (SELECT 1));",
        )
        .expect("the schema parses");
        let described = term(
            &database,
            table(&database, "docs"),
            &filter("team IN (SELECT team FROM members)"),
            "app",
        );
        assert!(
            matches!(described, Err(Error::NotATerm(_))),
            "{described:?}"
        );
    }

    #[test]
    fn a_term_names_the_member_column_matched_against_the_request() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE members (team TEXT, user_id TEXT, kind TEXT);
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             GRANT SELECT ON members, docs TO app;",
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
                SessionSetting::value(
                    "app.subjects",
                    SettingValue::Set {
                        element: sqlparser::ast::DataType::Text,
                        packing: SetPacking::Delimited(",".into()),
                    },
                )
                .expect("a set setting"),
            ],
        )
        .expect("a deployment");
        let docs = table(&database, "docs");
        let compared = |written: &str| -> Vec<(String, bool)> {
            term(&database, docs, &filter(written), "app")
                .expect("a membership filter")
                .comparisons(&database, &deployment)
                .expect("the member row is read")
                .iter()
                .map(|comparison| match comparison.operands() {
                    ComparisonOperands::Caller { column, .. } => {
                        (column.column_name().into(), true)
                    }
                    ComparisonOperands::Set { column, .. } => (column.column_name().into(), false),
                    other => panic!("unexpected comparison {other:?}"),
                })
                .collect()
        };
        assert_eq!(
            compared(
                "EXISTS (SELECT 1 FROM members m WHERE m.team = docs.team \
                 AND m.user_id = current_setting('app.user_id', true) AND m.kind = 'staff')"
            ),
            [("user_id".into(), true)]
        );
        assert_eq!(
            compared(
                "team IN (SELECT team FROM members \
                 WHERE user_id = ANY(string_to_array(current_setting('app.subjects', true), ',')))"
            ),
            [("user_id".into(), false)]
        );
        assert_eq!(
            compared("team IN (SELECT team FROM members WHERE kind = 'staff')"),
            []
        );
    }

    const LINK_IDS: &str = "FROM jsonb_to_recordset(current_setting('app.link_ids', true)::jsonb) \
                            AS link(namespace_id UUID, id UUID)";

    fn link_grants() -> ParserDB {
        ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE links (namespace_id UUID, id UUID);
             CREATE TABLE grants (resource_id UUID, grantee_namespace_id UUID, grantee_id UUID);
             CREATE TABLE things (id INT PRIMARY KEY, resource_id UUID);
             GRANT SELECT ON links, grants, things TO app;
             CREATE FUNCTION link_ids() RETURNS TABLE (namespace_id UUID, id UUID)
                 LANGUAGE sql STABLE AS $$ SELECT * FROM jsonb_to_recordset(
                     current_setting('app.link_ids', true)::jsonb) AS link(namespace_id UUID, id UUID) $$;
             CREATE FUNCTION linked() RETURNS TABLE (namespace_id UUID, id UUID)
                 LANGUAGE sql STABLE AS $$ SELECT namespace_id, id FROM links $$;",
        )
        .expect("the schema parses")
    }

    /// The term of the filter on `things` through the grants whose grantee
    /// is among `rows`.
    fn link_grants_term(database: &ParserDB, rows: &str) -> Result<Term, Error> {
        term(
            database,
            table(database, "things"),
            &filter(&format!(
                "resource_id IN (SELECT resource_id FROM grants \
                 WHERE (grantee_namespace_id, grantee_id) IN ({rows}))"
            )),
            "app",
        )
    }

    #[test]
    fn a_term_keeps_a_member_condition_comparing_with_a_row_set_of_the_session() {
        let database = link_grants();
        let field = |name: &str| RowField {
            name: name.into(),
            data_type: DataType::Uuid,
        };
        let deployment = Deployment::new(
            "app",
            ["app"],
            vec![
                SessionSetting::value(
                    "app.link_ids",
                    SettingValue::RowSet {
                        fields: vec![field("namespace_id"), field("id")],
                    },
                )
                .expect("a row set setting"),
            ],
        )
        .expect("a deployment");
        let namespace = "00000000-0000-0000-0000-000000000001";
        let linked = "00000000-0000-0000-0000-000000000002";
        let request = Request {
            role: "app".into(),
            settings: BTreeMap::from([(
                "app.link_ids".into(),
                format!(r#"[{{"namespace_id": "{namespace}", "id": "{linked}"}}]"#),
            )]),
        };
        let grant: Image = [
            ("resource_id".into(), Some(linked.into())),
            ("grantee_namespace_id".into(), Some(namespace.into())),
            ("grantee_id".into(), Some(linked.into())),
        ]
        .into_iter()
        .collect();
        for rows in [
            format!("SELECT link.namespace_id, link.id {LINK_IDS}"),
            format!("SELECT namespace_id, id {LINK_IDS}"),
            format!("SELECT * {LINK_IDS}"),
        ] {
            let described = link_grants_term(&database, &rows)
                .unwrap_or_else(|error| panic!("{rows}: {error:?}"));
            assert_eq!(
                described.pairs(),
                [("resource_id".into(), "resource_id".into())]
            );
            let compared = described
                .comparisons(&database, &deployment)
                .unwrap_or_else(|error| panic!("{rows}: {error:?}"));
            let [comparison] = compared.as_slice() else {
                panic!("{rows}: one comparison in {compared:?}");
            };
            let ComparisonOperands::RowSet { columns } = comparison.operands() else {
                panic!("{rows}: a row set in {comparison:?}");
            };
            let columns: Vec<(&str, &str)> = columns
                .iter()
                .map(|(column, field)| (column.column_name(), field.name.as_str()))
                .collect();
            assert_eq!(
                columns,
                [
                    ("grantee_namespace_id", "namespace_id"),
                    ("grantee_id", "id")
                ],
                "{rows}"
            );
            let concerns = described
                .member()
                .concerns(&database, &deployment, &request, &grant)
                .unwrap_or_else(|error| panic!("{rows}: {error:?}"));
            assert!(concerns, "{rows}");
        }
        let accessed =
            link_grants_term(&database, "SELECT * FROM link_ids()").expect("a membership filter");
        assert!(accessed.member().relevance().is_some());
    }

    #[test]
    fn a_member_condition_comparing_with_rows_beyond_the_session_is_refused() {
        let database = link_grants();
        for refused in [
            "SELECT namespace_id, id FROM links".to_owned(),
            "SELECT * FROM linked()".to_owned(),
            format!("SELECT link.namespace_id, grantee_id {LINK_IDS}"),
            "SELECT * FROM jsonb_to_recordset(grantee_id::text::jsonb) \
             AS link(namespace_id UUID, id UUID)"
                .to_owned(),
            format!("SELECT link.namespace_id, link.id {LINK_IDS} WHERE link.id = grantee_id"),
        ] {
            let described = link_grants_term(&database, &refused);
            assert!(
                matches!(described, Err(Error::NotATerm(_))),
                "{refused}: {described:?}"
            );
        }
    }

    #[test]
    fn a_term_carries_the_member_table_policies_into_its_relevance() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE authenticated;
             CREATE ROLE bot;
             CREATE ROLE outsider;
             CREATE TABLE team_members (team_id TEXT NOT NULL, member_id TEXT NOT NULL,
                 PRIMARY KEY (team_id, member_id));
             CREATE TABLE team_notes (id INT PRIMARY KEY, team_id TEXT NOT NULL);
             ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
             CREATE POLICY open ON team_members USING (true);
             CREATE POLICY cap ON team_members AS RESTRICTIVE FOR SELECT TO bot
                 USING ('team_members:read' = ANY(string_to_array(current_setting('app.bot_list', true), ',')));
             GRANT SELECT ON team_notes, team_members TO authenticated, bot;
             GRANT SELECT ON team_notes TO outsider;",
        )
        .expect("the schema parses");
        let deployment = Deployment::new(
            "authenticated",
            ["authenticated", "bot", "outsider"],
            vec![
                SessionSetting::value(
                    "app.user_id",
                    SettingValue::Caller(sqlparser::ast::DataType::Text),
                )
                .expect("a caller setting"),
                SessionSetting::value(
                    "app.bot_list",
                    SettingValue::Set {
                        element: sqlparser::ast::DataType::Text,
                        packing: SetPacking::Delimited(",".into()),
                    },
                )
                .expect("a set setting"),
            ],
        )
        .expect("a deployment");
        let notes = table(&database, "team_notes");
        let written = filter(
            "team_id IN (SELECT team_id FROM team_members \
             WHERE member_id = current_setting('app.user_id', true))",
        );
        let row: Image = [
            ("team_id".into(), Some("red".into())),
            ("member_id".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let concerns = |role: &str, list: &str| {
            term(&database, notes, &written, role)
                .expect("a membership filter")
                .member()
                .concerns(
                    &database,
                    &deployment,
                    &Request {
                        role: role.into(),
                        settings: BTreeMap::from([
                            ("app.user_id".into(), "alice".into()),
                            ("app.bot_list".into(), list.into()),
                        ]),
                    },
                    &row,
                )
                .expect("the relevance evaluates")
        };
        for role in ["authenticated", "bot"] {
            let described = term(&database, notes, &written, role).expect("a membership filter");
            assert_eq!(
                described.pairs(),
                [("team_id".into(), "team_id".into())],
                "{role}"
            );
        }
        assert!(concerns("authenticated", ""));
        assert!(concerns("bot", "team_members:read"));
        assert!(!concerns("bot", "notes:read"));
        assert!(matches!(
            term(&database, notes, &written, "outsider"),
            Err(Error::NotATerm(_))
        ));
    }

    #[test]
    fn a_term_names_each_column_and_table_as_postgresql_stores_it() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE Team_Members (TeamId INTEGER, UserId TEXT, \"Kind\" TEXT,
                 PRIMARY KEY (TeamId, UserId));
             CREATE TABLE Notes (Id INTEGER PRIMARY KEY, TeamId INTEGER);
             GRANT SELECT ON Notes, Team_Members TO app;",
        )
        .expect("the schema parses");
        let notes = table(&database, "Notes");
        let row: Image = [
            ("teamid".into(), Some("1".into())),
            ("userid".into(), Some("alice".into())),
            ("Kind".into(), Some("staff".into())),
        ]
        .into_iter()
        .collect();
        for written in [
            "TeamId IN (SELECT TeamId FROM team_members \
             WHERE UserId = current_setting('app.user_id', true) AND \"Kind\" = 'staff')",
            "teamid IN (SELECT teamid FROM TEAM_MEMBERS \
             WHERE userid = current_setting('app.user_id', true) AND \"Kind\" = 'staff')",
            "EXISTS (SELECT 1 FROM Team_Members WHERE Team_Members.TeamId = Notes.TeamId \
             AND team_members.UserId = current_setting('app.user_id', true) AND \"Kind\" = 'staff')",
        ] {
            let described = term(&database, notes, &filter(written), "app")
                .unwrap_or_else(|error| panic!("{written}: {error:?}"));
            assert_eq!(described.member().name(), "team_members", "{written}");
            assert_eq!(
                described.pairs(),
                [("teamid".into(), "teamid".into())],
                "{written}"
            );
            let compared: Vec<String> = described
                .comparisons(&database, &deployment())
                .expect("the member row is read")
                .iter()
                .map(|comparison| match comparison.operands() {
                    ComparisonOperands::Caller { column, .. } => {
                        column.stored_column_name().into_owned()
                    }
                    other => panic!("unexpected comparison {other:?}"),
                })
                .collect();
            assert_eq!(compared, ["userid"], "{written}");
            let concerns = |user| {
                described
                    .member()
                    .concerns(&database, &deployment(), &caller(user), &row)
                    .expect("the relevance evaluates")
            };
            assert!(concerns("alice"), "{written}: {:?}", described.member());
            assert!(!concerns("bob"), "{written}: {:?}", described.member());
        }
        for refused in [
            "\"TeamId\" IN (SELECT \"TeamId\" FROM team_members \
             WHERE \"UserId\" = current_setting('app.user_id', true))",
            "TeamId IN (SELECT TeamId FROM team_members WHERE Kind = 'staff')",
        ] {
            let described = term(&database, notes, &filter(refused), "app");
            assert!(
                matches!(described, Err(Error::NotATerm(_))),
                "{refused}: {described:?}"
            );
        }
    }

    #[test]
    fn the_settings_a_table_depends_on_include_its_helpers_and_the_tables_it_reads() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE teams (id TEXT PRIMARY KEY, tenant TEXT NOT NULL);
             CREATE TABLE items (id INT PRIMARY KEY, team TEXT NOT NULL, owner TEXT NOT NULL);
             CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);
             CREATE TABLE logs (id INT PRIMARY KEY, kind TEXT NOT NULL);
             CREATE TABLE open_rows (id INT PRIMARY KEY);
             CREATE FUNCTION subjects() RETURNS TEXT[] LANGUAGE sql STABLE
                 AS $$ SELECT string_to_array(current_setting('app.subjects', true), ',') $$;
             CREATE FUNCTION allowed() RETURNS BOOLEAN LANGUAGE plpgsql STABLE
                 AS $$ BEGIN RETURN true; END $$;
             ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
             ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
             ALTER TABLE logs ENABLE ROW LEVEL SECURITY;
             ALTER TABLE open_rows ENABLE ROW LEVEL SECURITY;
             CREATE POLICY tenant ON teams USING (tenant = current_setting('app.tenant'::text, true));
             CREATE POLICY own ON items USING (owner = current_setting('app.user_id', true)
                 OR owner = ANY(subjects())
                 OR team IN (SELECT id FROM teams));
             CREATE POLICY helper ON notes USING (allowed());
             CREATE POLICY named ON logs USING (current_setting(kind, true) IS NOT NULL);
             CREATE POLICY open ON open_rows USING (true);
             GRANT SELECT ON teams, items, notes, logs, open_rows TO app;
             GRANT EXECUTE ON FUNCTION subjects(), allowed() TO app;",
        )
        .expect("the schema parses");
        let read = |name: &str| {
            reads(&database, table(&database, name), SELECT, "app").expect("the reads")
        };
        let items = read("items");
        let items = items.settings();
        assert_eq!(
            items.named().collect::<Vec<_>>(),
            ["app.subjects", "app.tenant", "app.user_id"]
        );
        assert!(!items.every());
        assert!(items.reads("app.subjects"));
        assert!(!items.reads("app.other"));
        for opaque in ["notes", "logs"] {
            let opaque = read(opaque);
            let opaque = opaque.settings();
            assert!(opaque.every());
            assert!(opaque.reads("app.other"));
        }
        let open = read("open_rows");
        let open = open.settings();
        assert_eq!(open.named().count(), 0);
        assert!(!open.every());
        assert!(!open.reads("app.user_id"));
    }

    #[test]
    fn a_walk_reaching_every_level_through_two_branches_lists_each_read_once() {
        const DEPTH: usize = 40;
        let mut levels = String::new();
        for level in 1..=DEPTH {
            let below = level - 1;
            write!(
                levels,
                "CREATE TABLE t{level} (id INT PRIMARY KEY);
                     GRANT SELECT ON t{level} TO app;
                     ALTER TABLE t{level} ENABLE ROW LEVEL SECURITY;
                     CREATE FUNCTION a{level}() RETURNS SETOF INT LANGUAGE sql STABLE
                         AS $$ SELECT id FROM t{below} $$;
                     CREATE FUNCTION b{level}() RETURNS SETOF INT LANGUAGE sql STABLE
                         AS $$ SELECT id + 1 FROM t{below} $$;
                     CREATE POLICY below ON t{level} USING (id IN (SELECT * FROM a{level}())
                         OR id IN (SELECT * FROM b{level}()));
                     CREATE FUNCTION f{level}() RETURNS SETOF INT LANGUAGE sql STABLE
                         AS $$ SELECT * FROM f{below}() UNION SELECT * FROM f{below}() $$;"
            )
            .expect("a string takes any text");
        }
        let schema = format!(
            "CREATE ROLE app;
             CREATE TABLE t0 (id INT PRIMARY KEY);
             GRANT SELECT ON t0 TO app;
             CREATE FUNCTION f0() RETURNS SETOF INT LANGUAGE sql STABLE AS $$ SELECT id FROM t0 $$;
             {levels}
             CREATE TABLE top (id INT PRIMARY KEY);
             GRANT SELECT ON top TO app;
             ALTER TABLE top ENABLE ROW LEVEL SECURITY;
             CREATE POLICY helpers ON top USING (id IN (SELECT * FROM f{DEPTH}()));"
        );
        let database = ParserDB::parse(&PostgreSqlDialect {}, &schema).expect("the schema parses");
        let chained = reads(
            &database,
            table(&database, &format!("t{DEPTH}")),
            SELECT,
            "app",
        )
        .expect("reads");
        let names: Vec<&str> = chained.reads().iter().map(Read::name).collect();
        let below: Vec<String> = (0..DEPTH).rev().map(|level| format!("t{level}")).collect();
        assert_eq!(names, below);
        let called = reads(&database, table(&database, "top"), SELECT, "app").expect("reads");
        let names: Vec<&str> = called.reads().iter().map(Read::name).collect();
        assert_eq!(names, ["t0"]);
    }

    #[test]
    fn a_definer_helper_reading_its_callers_table_reads_it_under_its_owners_policies() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE ROLE keeper;
             CREATE TABLE docs (id INT PRIMARY KEY, team TEXT);
             CREATE TABLE members (team TEXT, user_id TEXT);
             GRANT SELECT ON docs, members TO app, keeper;
             CREATE FUNCTION shared_docs() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
                 AS $$ SELECT id FROM docs $$;
             ALTER FUNCTION shared_docs() OWNER TO keeper;
             ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
             CREATE POLICY shared ON docs TO app USING (id IN (SELECT * FROM shared_docs()));
             CREATE POLICY team ON docs TO keeper USING (EXISTS (SELECT 1 FROM members m
                 WHERE m.team = docs.team AND m.user_id = current_setting('app.user_id', true)));",
        )
        .expect("the schema parses");
        let docs = table(&database, "docs");
        let walked = reads(&database, docs, SELECT, "app").expect("reads");
        let [members] = read_of(&walked, "members")[..] else {
            panic!("one read of members in {walked:?}");
        };
        let row: Image = [
            ("team".into(), Some("red".into())),
            ("user_id".into(), Some("alice".into())),
        ]
        .into_iter()
        .collect();
        let concerns = |user| {
            members
                .concerns(&database, &deployment(), &caller(user), &row)
                .expect("the relevance evaluates")
        };
        assert!(concerns("alice"));
        assert!(!concerns("bob"));
        assert_eq!(
            walked.settings().named().collect::<Vec<_>>(),
            ["app.user_id"]
        );
    }
}
