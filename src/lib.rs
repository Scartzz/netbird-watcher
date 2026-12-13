#![forbid(unsafe_code)]

pub mod agent;
pub mod config;
pub mod dashboard;
pub mod docker;
pub mod error_page;
pub(crate) mod fleet;
pub mod ingress;
pub mod labels;
pub mod netbird;
pub mod operations;
pub mod reconcile;
pub(crate) mod restrictions;
mod route_env;
pub mod runtime;
pub mod state;
mod tls_error_page;
