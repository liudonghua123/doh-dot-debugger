//! Query engine: DoH (RFC 8484 POST/GET + Google JSON) and DoT, with byte taps.

pub mod dot;
pub mod h2;
pub mod run;

pub use run::run_query;
