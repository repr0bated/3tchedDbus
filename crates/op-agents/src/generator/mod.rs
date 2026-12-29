//! Parse markdown projections of the native agent catalog.

pub mod md_parser;

pub use md_parser::{AgentDefinition, ParsedCapabilities, parse_agent_markdown};
