use alloc::{format, string::String, vec, vec::Vec};
use core::{borrow::Borrow, ops::ControlFlow};

use sql_traits::{prelude::*, utils::walk::walk_expressions_mut};

use crate::{
    Answer, Error, Request, ResidualGate, Statement,
    judge::parse,
    reads::{SettingRead, setting_read, split_settings},
    residual::{Residual, gated, rendered},
};

/// The alias of the watcher list in a set statement.
const WATCHERS: &str = "\"rlsish watchers\"";

/// What PostgreSQL answers for a statement's policies for many watchers of
/// one role at once.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SetResidual {
    /// No policy applies.
    Exempt,
    /// PostgreSQL refuses the statement with this SQLSTATE.
    Raised(String),
    /// PostgreSQL refuses the statement for a role that lacks its privileges,
    /// with the SQLSTATE this `EXPLAIN` of it raises for each watcher, as
    /// [`Residual::Planned`] does.
    Planned(String),
    /// These gates, asked once per group of watchers.
    Gates(SetGates),
}

/// The gates of a [`SetResidual`] and how its watchers group.
///
/// Each clause's statement runs once per group as the role, in a transaction
/// or savepoint of its own with the [`SetGates::shared`] settings of the
/// group set. It binds the row as `$1` and the [`SetGates::bindings`] arrays
/// after it, each as `text[]`, and answers one boolean `passes` per watcher,
/// in the order of the arrays. A group whose statement errors is answered
/// watcher by watcher with [`residual`](crate::residual). The
/// [`SetGates::planning`] statement runs once per distinct combination of
/// the group's settings, each combination set on the session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SetGates {
    /// The settings PostgreSQL reads on its own, absent when it may read any.
    shared: Option<Vec<String>>,
    /// The settings the statements read from the watcher list.
    columns: Vec<String>,
    planning: Option<String>,
    gates: Vec<ResidualGate>,
}

impl SetGates {
    /// The gates, the filtering ones first.
    #[must_use]
    pub fn gates(&self) -> &[ResidualGate] {
        &self.gates
    }

    /// `EXPLAIN` of the statement, which raises where PostgreSQL's planning
    /// does, absent for a statement that scans no row.
    #[must_use]
    pub fn planning(&self) -> Option<&str> {
        self.planning.as_deref()
    }

    /// `requests` split into the groups one statement answers together, each
    /// group the positions of its requests in order.
    #[must_use]
    pub fn groups(&self, requests: &[impl Borrow<Request>]) -> Vec<Vec<usize>> {
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for (position, request) in requests.iter().enumerate() {
            match groups
                .iter_mut()
                .find(|group| self.agree(requests[group[0]].borrow(), request.borrow()))
            {
                Some(group) => group.push(position),
                None => groups.push(vec![position]),
            }
        }
        groups
    }

    /// Whether one statement answers `first` and `second` together.
    fn agree(&self, first: &Request, second: &Request) -> bool {
        first.role == second.role
            && match &self.shared {
                None => first.settings == second.settings,
                Some(shared) => shared
                    .iter()
                    .all(|name| value(first, name) == value(second, name)),
            }
    }

    /// The settings the session sets for the group `request` belongs to,
    /// as `request` holds them.
    #[must_use]
    pub fn shared<'r>(&self, request: &'r Request) -> Vec<(&'r str, &'r str)> {
        request
            .settings
            .iter()
            .filter(|(name, _)| {
                self.shared.as_ref().is_none_or(|shared| {
                    shared
                        .iter()
                        .any(|shared| shared.eq_ignore_ascii_case(name))
                })
            })
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }

    /// The arrays a group's statements bind after the row, for `requests` in
    /// order. The first labels each watcher, and each further one holds one
    /// setting the statements read from the list, `None` where a request
    /// does not set it.
    #[must_use]
    pub fn bindings(&self, requests: &[impl Borrow<Request>]) -> Vec<Vec<Option<String>>> {
        let mut bindings = Vec::with_capacity(self.columns.len() + 1);
        bindings.push(
            (1..=requests.len())
                .map(|label| Some(format!("{label}")))
                .collect(),
        );
        for column in &self.columns {
            bindings.push(
                requests
                    .iter()
                    .map(|request| value(request.borrow(), column).map(String::from))
                    .collect(),
            );
        }
        bindings
    }

    /// Each watcher's answer, `planned` holding what the planning statement
    /// answered under each watcher's settings, `Ok` where there is none, and
    /// `passes` each clause's answers in the order of [`SetGates::gates`] and
    /// their clauses, one per watcher.
    ///
    /// # Panics
    ///
    /// Panics when `passes` answers fewer gates or clauses than the set
    /// holds, or a clause answers fewer watchers than `planned` holds.
    #[must_use]
    pub fn answers(
        &self,
        planned: &[Result<(), String>],
        passes: &[Vec<Vec<bool>>],
    ) -> Vec<Answer> {
        planned
            .iter()
            .enumerate()
            .map(|(watcher, planned)| {
                if let Err(sqlstate) = planned {
                    return Answer::Raised(sqlstate.clone());
                }
                let clauses: Vec<Vec<Result<bool, String>>> = passes
                    .iter()
                    .map(|gate| gate.iter().map(|clause| Ok(clause[watcher])).collect())
                    .collect();
                gated(&self.gates, &clauses)
            })
            .collect()
    }
}

/// The value `request` sets for the setting `name`.
fn value<'r>(request: &'r Request, name: &str) -> Option<&'r str> {
    request
        .settings
        .iter()
        .find(|(set, _)| set.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The policies `statement` on `table` runs when `role` acts, as statements
/// PostgreSQL answers for many watchers of `role` at once.
///
/// A setting a gate reads in its own text is read from the watcher list.
/// Every setting PostgreSQL reads on its own while it runs the gate, in a
/// helper or view body or the policies of a table the gate reads, is shared
/// by the watchers of a group and set on the session.
///
/// # Errors
///
/// Returns an [`Error`] where [`residual`](crate::residual) and
/// [`reads`](crate::reads) do.
pub fn set_residual<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    statement: Statement<'_>,
    role: &str,
) -> Result<SetResidual, Error> {
    let (written, shared) = split_settings(database, table, statement, role)?;
    let columns: Vec<String> = match &shared {
        Some(shared) => written.difference(shared).cloned().collect(),
        None => Vec::new(),
    };
    let residual = rendered(
        database,
        table,
        statement,
        role,
        |predicate, relation, alias| {
            let mut predicate = parse(&predicate)?;
            let mut failure = None;
            let _ = walk_expressions_mut(&mut predicate, |expression| {
                let Some(SettingRead::Named(name)) = setting_read(expression) else {
                    return ControlFlow::Continue(());
                };
                let Some(position) = columns
                    .iter()
                    .position(|column| column.eq_ignore_ascii_case(name))
                else {
                    return ControlFlow::Continue(());
                };
                match parse(&format!(
                    "COALESCE({WATCHERS}.{}, {expression})",
                    column(position)
                )) {
                    Ok(read) => {
                        *expression = read;
                        ControlFlow::Continue(())
                    }
                    Err(error) => {
                        failure = Some(error);
                        ControlFlow::Break(())
                    }
                }
            });
            if let Some(error) = failure {
                return Err(error);
            }
            let mut arrays = vec![String::from("CAST($2 AS text[])")];
            let mut names = vec![String::from("\"rlsish watcher\"")];
            for (position, _) in columns.iter().enumerate() {
                arrays.push(format!("CAST(${} AS text[])", position + 3));
                names.push(column(position));
            }
            Ok(format!(
                "SELECT COALESCE(({predicate}), false) AS passes \
                 FROM unnest({}) WITH ORDINALITY AS {WATCHERS}({}, \"rlsish position\") \
                 CROSS JOIN (SELECT (CAST($1 AS {relation})).*) AS {alias} \
                 ORDER BY {WATCHERS}.\"rlsish position\"",
                arrays.join(", "),
                names.join(", ")
            ))
        },
    )?;
    Ok(match residual {
        Residual::Exempt => SetResidual::Exempt,
        Residual::Raised(sqlstate) => SetResidual::Raised(sqlstate),
        Residual::Planned(planning) => SetResidual::Planned(planning),
        Residual::Gates { planning, gates } => SetResidual::Gates(SetGates {
            shared: shared.map(|shared| shared.into_iter().collect()),
            columns,
            planning,
            gates,
        }),
    })
}

/// The name of the watcher list's column for the setting at `position`.
fn column(position: usize) -> String {
    format!("\"rlsish setting {}\"", position + 1)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use sql_traits::structs::ParserDB;
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;

    fn request(user: &str, tenant: &str) -> Request {
        Request {
            role: "app".into(),
            settings: BTreeMap::from([
                ("app.user_id".into(), user.into()),
                ("App.Tenant".into(), tenant.into()),
            ]),
        }
    }

    #[test]
    fn watchers_group_by_the_settings_postgres_reads_on_its_own() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE ROLE app;
             CREATE TABLE members (team TEXT NOT NULL, user_id TEXT NOT NULL, tenant TEXT NOT NULL);
             CREATE TABLE items (id INT PRIMARY KEY, team TEXT NOT NULL, owner TEXT NOT NULL);
             CREATE FUNCTION subjects() RETURNS TEXT[] LANGUAGE sql STABLE
                 AS $$ SELECT string_to_array(current_setting('app.subjects', true), ',') $$;
             ALTER TABLE members ENABLE ROW LEVEL SECURITY;
             ALTER TABLE items ENABLE ROW LEVEL SECURITY;
             CREATE POLICY tenant ON members USING (tenant = current_setting('app.tenant', true));
             CREATE POLICY own ON items USING (owner = current_setting('app.user_id', true)
                 OR owner = ANY(subjects())
                 OR team IN (SELECT team FROM members
                     WHERE user_id = current_setting('app.user_id', true)));
             GRANT SELECT ON members, items TO app;
             GRANT EXECUTE ON FUNCTION subjects() TO app;",
        )
        .expect("the schema parses");
        let items = database
            .tables()
            .find(|table| table.table_name() == "items")
            .expect("the table exists");
        let SetResidual::Gates(gates) =
            set_residual(&database, items, Statement::Select { columns: &[] }, "app")
                .expect("the set residual")
        else {
            panic!("items is gated");
        };
        let requests = [
            request("alice", "red"),
            request("bob", "red"),
            request("carol", "blue"),
        ];
        assert_eq!(gates.groups(&requests), [vec![0, 1], vec![2]]);
        let watchers: Vec<&Request> = requests.iter().collect();
        assert_eq!(gates.groups(&watchers), [vec![0, 1], vec![2]]);
        assert_eq!(gates.shared(&requests[0]), [("App.Tenant", "red")]);
        assert_eq!(
            gates.bindings(&requests[..2]),
            gates.bindings(&watchers[..2])
        );
        assert_eq!(
            gates.bindings(&watchers[..2]),
            [
                vec![Some("1".into()), Some("2".into())],
                vec![Some("alice".into()), Some("bob".into())],
            ]
        );
        assert_eq!(
            gates.answers(
                &[Ok(()), Ok(())],
                &[vec![
                    vec![true, false],
                    vec![false, false],
                    vec![false, false]
                ]]
            ),
            [Answer::Allowed, Answer::Filtered]
        );
        assert_eq!(
            gates.answers(
                &[Err("42704".into())],
                &[vec![vec![true], vec![true], vec![true]]]
            ),
            [Answer::Raised("42704".into())]
        );
    }
}
