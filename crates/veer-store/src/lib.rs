//! Port of internal/store (and, later, internal/app/db_*.go).
//!
//! `sql` reproduces the Go `database/sql` + `modernc.org/sqlite` layer the
//! store runs on, over SQLite or (`store-fs`) a small engine of its own; the `db_*` modules port the Go files of the same name.
//! Go functions become snake_case functions taking `&dyn RuleStore` (a
//! [`Db`] or a [`Tx`]); Go `(*T, error)` lookups that report `sql.ErrNoRows`
//! keep doing so (check with [`is_no_rows`]), and Go's `...OrNil` lookups
//! return `Option`. Functions that Go guards with `if db == nil` take an
//! `Option` store.

#[cfg(not(any(feature = "store-sqlite", feature = "store-fs")))]
compile_error!("veer-store needs an engine: feature store-sqlite or store-fs");

mod goshim;

pub mod db;
pub mod db_devices;
pub mod db_dhcpv4_leases;
pub mod db_egress_nat;
pub mod db_ipv6_assignments;
pub mod db_managed_networks;
pub mod db_plugin_audit;
pub mod db_plugin_event_deliveries;
pub mod db_plugin_logs;
pub mod db_plugin_net_transactions;
pub mod db_plugin_operations;
pub mod db_plugin_owned_resources;
pub mod db_plugin_records;
pub mod db_plugin_resource_schemas;
pub mod db_plugin_states;
pub mod db_ranges;
pub mod db_rules;
pub mod db_sites;
#[cfg(feature = "store-fs")]
pub mod fs;
pub mod sql;
#[cfg(feature = "store-sqlite")]
mod sqlite;
pub mod types;

pub use db::*;
pub use db_devices::*;
pub use db_dhcpv4_leases::*;
pub use db_egress_nat::*;
pub use db_ipv6_assignments::*;
pub use db_managed_networks::*;
pub use db_plugin_audit::*;
pub use db_plugin_event_deliveries::*;
pub use db_plugin_logs::*;
pub use db_plugin_net_transactions::*;
pub use db_plugin_operations::*;
pub use db_plugin_owned_resources::*;
pub use db_plugin_records::*;
pub use db_plugin_resource_schemas::*;
pub use db_plugin_states::*;
pub use db_ranges::*;
pub use db_rules::*;
pub use db_sites::*;
pub use goshim::set_log_output;
pub use sql::{
    is_no_rows, query_row, query_rows, sqlite_error_code, Db, ErrDbClosed, ErrNoRows, ErrTxDone, ExecResult,
    GoRow, GoText, RuleStore, SqliteError, ToSql, Tx, SQLITE_BUSY, SQLITE_CONSTRAINT_UNIQUE,
};
pub use types::*;

/// What a database file of this build is written by: SQLite, or the file
/// store. Neither reads the other's.
pub const ENGINE_NAME: &str = if cfg!(feature = "store-sqlite") { "sqlite" } else { "file" };
