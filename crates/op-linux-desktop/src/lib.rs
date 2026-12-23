//! Linux desktop integration: the parts the bridge, the optional desktop
//! connector and the protected executor share. This crate carries records;
//! it holds no identity credential and decides no authority.

pub mod wire;
pub mod transport;
pub mod connector;
pub mod session;
pub mod revocation;
pub mod player;
pub mod mount;
