//! Builds the classification packs of `device-catalog`.
//!
//! `docs/FORMAT.md` describes the files this crate reads and writes.

pub mod catalog;
pub mod convert;
mod csv;
pub mod fetch;
mod host;
pub mod maps;
pub mod pack;
pub mod problem;
pub mod rows;
pub mod sign;
pub mod sources;
pub mod update;
pub mod version;
pub mod vocab;
