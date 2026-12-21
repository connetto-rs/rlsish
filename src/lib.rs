#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

mod absent;
mod error;
mod image;
mod judge;
#[cfg(feature = "serde")]
mod persisted;
mod reads;
mod request;
mod residual;
mod rule;
mod set;
#[cfg(test)]
mod testdb;

#[cfg(feature = "parity")]
pub mod parity;

#[doc = include_str!("../FORMS.md")]
pub mod forms {}

pub use absent::absent_caller;
pub use error::Error;
pub use image::{Image, ImageRow, Row};
pub use judge::{Answer, Judge, RequestJudge, Statement, judge};
pub use reads::{Read, Reads, Settings, Term, reads, term};
pub use request::Request;
pub use residual::{Combination, Residual, ResidualGate, WriteResidual, residual};
pub use rule::{Rule, read_rule};
pub use set::{SetGates, SetResidual, set_residual};
