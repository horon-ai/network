#![deny(unsafe_code)]

pub mod events_wire;
pub mod protocol;
pub mod skill;
pub mod sql_db;
pub mod store;

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod edge;
#[cfg(target_arch = "wasm32")]
pub use edge::*;
