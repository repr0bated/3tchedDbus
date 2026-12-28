//! The crates, source files and services this bridge was built from.
//!
//! The bridge's own root holds no source tree, so the graph that
//! `scripts/crate-graph.sh` makes is compiled in. `scripts/docs-refresh.sh`
//! renews the file after each commit, `dev-release.sh` checks it before a
//! build, and every refresh of the live system graph includes it.
use serde_json::Value;
use std::sync::LazyLock;

pub(crate) static SOURCE_GRAPH: LazyLock<SourceGraph> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../docs/crate-graph/crate-graph.json"))
        .expect("the committed crate graph is valid")
});

#[derive(serde::Deserialize)]
pub(crate) struct SourceGraph {
    pub nodes: Vec<SourceNode>,
    pub edges: Vec<SourceEdge>,
}

#[derive(serde::Deserialize)]
pub(crate) struct SourceNode {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub props: Value,
}

#[derive(serde::Deserialize)]
pub(crate) struct SourceEdge {
    pub src: String,
    pub rel: String,
    pub dst: String,
}
