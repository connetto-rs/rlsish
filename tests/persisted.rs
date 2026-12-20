//! Every result rlsish determines from a fixture schema, stored and reloaded.

use std::fmt::Debug;

use rlsish::{Request, Rule, Statement, read_rule, reads, residual, set_residual, term};
use serde::{Serialize, de::DeserializeOwned};
use sql_traits::{parity::fixtures, prelude::*};
use sqlparser::ast::{BinaryOperator, Expr};

mod common;

/// `value` as it reads back after being stored.
fn reloaded<T: Serialize + DeserializeOwned>(value: &T) -> T {
    let stored = serde_json::to_string(value).expect("the value stores");
    serde_json::from_str(&stored).unwrap_or_else(|error| panic!("{stored} reloads: {error}"))
}

/// Asserts `value` reloads equal to itself, counting it.
fn persists<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T, count: &mut usize) {
    assert_eq!(&reloaded(value), value);
    *count += 1;
}

/// The clauses of `expression` under `AND`, parentheses unwrapped.
fn clauses<'e>(expression: &'e Expr, found: &mut Vec<&'e Expr>) {
    match expression {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            clauses(left, found);
            clauses(right, found);
        }
        Expr::Nested(inner) => clauses(inner, found),
        clause => found.push(clause),
    }
}

#[test]
fn every_determined_result_reloads_equal() {
    let mut count = 0;
    let mut terms = 0;
    for fixture in fixtures() {
        let case = fixture.expect("the embedded fixture loads").case;
        let lease = common::POOL.lease().expect("a cluster comes free");
        let loaded = lease.create_database().expect("the database is created");
        loaded
            .apply(&case.schema)
            .unwrap_or_else(|error| panic!("{}: applying the schema: {error}", case.name));
        let database = common::catalog(
            &mut loaded.connect().expect("connecting to the database"),
            loaded.name(),
        );
        let deployment = case
            .config
            .deployment()
            .expect("the case declares its deployment");
        for declared in &case.config.tables {
            let Some(table) = database
                .tables()
                .find(|table| table.stored_table_name() == declared.name)
            else {
                continue;
            };
            let columns: Vec<&str> = declared.columns.iter().map(String::as_str).collect();
            let statement = Statement::Select { columns: &columns };
            for caller in &case.config.callers {
                let role = caller.role.as_str();
                if database.role(role).is_none() {
                    continue;
                }
                let request = Request {
                    role: caller.role.clone(),
                    settings: caller.settings.clone(),
                };
                persists(&request, &mut count);
                if let Ok(rule) = read_rule(&database, table, &columns, role) {
                    persists(&rule, &mut count);
                    if let Ok(settled) = rule.settled(&database, &deployment, table, &request) {
                        persists(&settled, &mut count);
                    }
                    if let Rule::Condition(condition) = &rule {
                        let mut found = Vec::new();
                        clauses(condition, &mut found);
                        for clause in found {
                            if let Ok(term) = term(&database, table, clause, role) {
                                persists(&term, &mut terms);
                            }
                        }
                    }
                }
                if let Ok(residual) = residual(&database, table, statement, role) {
                    persists(&residual, &mut count);
                }
                if let Ok(set) = set_residual(&database, table, statement, role) {
                    persists(&set, &mut count);
                }
                if let Ok(reads) = reads(&database, table, statement, role) {
                    persists(&reads, &mut count);
                }
            }
        }
    }
    println!("{count} results and {terms} terms reloaded");
    assert!(
        count > 0 && terms > 0,
        "the fixtures determine results and terms"
    );
}
