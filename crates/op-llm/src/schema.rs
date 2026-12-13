//! Provider and tool shapes shared with plugin schemas.
//!
//! op-llm does not own a second router schema. Callers that need a projection
//! type import it from `common::llm_projection`.

pub use op_plugins::state_plugins::common::llm_projection::{
    ConfigSchema, LlmProjection, LlmTool, ModelRoute, Provider, Router, StructuredOutput, UiSurface,
};
