//! Transport-independent OCI Distribution and Azure Container Registry (ACR)
//! protocol contracts for Azcrate.
//!
//! This crate intentionally carries no async runtime (`tokio`) or web server
//! (`axum`) dependencies so every parsing, rewriting, pagination, seeding,
//! access-control, and ownership invariant can be tested deterministically.

pub mod access;
pub mod acr;
pub mod launcher;
pub mod oci;
pub mod seed;
