//! Emit dynamic agent definitions from the Rust catalog.
//!
//! The Rust catalog (`builtin_agent_descriptors`) is the source of truth; the
//! markdown under `.agents/generated/` is derived output.
//!
//! `--check` compares declared IDs and provenance with the historical source
//! inventory and reads the projection through the same parser as consumers.
//!
//!   gen-agent-defs            write definitions
//!   gen-agent-defs --check    exit 1 if on-disk output is stale (CI drift gate)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use op_agents::{AgentDescriptor, GLOBAL_REGISTRY, builtin_agent_descriptors, generator, recipes};

const OUT_DIR: &str = ".agents/generated";
const DEFAULT_MODEL: &str = "sonnet";

fn main() -> Result<()> {
    let check_only = std::env::args().any(|a| a == "--check");
    let root = repo_root()?;
    let out_dir = root.join(OUT_DIR);

    let mut rendered = BTreeMap::new();
    for descriptor in builtin_agent_descriptors() {
        let id = descriptor.agent_type.as_str();
        let seed = recipes::native_seed(id)?;
        let body = render(&descriptor);
        ensure!(generator::parse_agent_markdown(&body)?.name == id,
            "rendered frontmatter does not preserve native ID {id}");
        ensure!(rendered.insert(id.to_owned(), body).is_none(), "duplicate descriptor: {id}");
        if check_only {
            let implementation = GLOBAL_REGISTRY.get(id).context("missing native declaration")?;
            if implementation.id() == id {
                println!("native: {id}");
            } else {
                println!("native: {id} shares implementation {}", implementation.id());
            }
            for source in &seed.source_refs {
                if source.source_id.starts_with("historical:") {
                    println!("  {} -> {id}", source.source_id);
                }
            }
        }
    }

    if check_only {
        inventory_history(&root)?;
        return check(&out_dir, &rendered);
    }

    // Clear stale files first: an agent removed from the catalog must not
    // linger on disk as a definition nothing backs.
    if out_dir.exists() {
        for entry in std::fs::read_dir(&out_dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "md") {
                std::fs::remove_file(&path)?;
            }
        }
    }
    std::fs::create_dir_all(&out_dir).with_context(|| format!("creating {}", out_dir.display()))?;

    for (agent_type, body) in &rendered {
        let path = out_dir.join(format!("{agent_type}.md"));
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    }

    println!("wrote {} agent definitions to {}", rendered.len(), OUT_DIR);
    Ok(())
}

/// Reconcile the remaining historical literal declarations without loading
/// their implementations. Retired sources keep their manifest provenance.
fn inventory_history(root: &Path) -> Result<()> {
    let mut manifest = BTreeMap::new();
    for (id, path) in recipes::historical_declarations() {
        ensure!(manifest.insert(id, path).is_none(), "duplicate historical declaration: {id}");
    }
    let mut seen = BTreeMap::new();
    let literal = regex::Regex::new(
        r#"(?m)^\s*fn\s+agent_type\s*\(\s*&self\s*\)\s*->\s*&str\s*\{\s*"([^"]+)"\s*\}"#,
    )?;
    let mut folders = vec![root.join("crates/op-agents/src/agents")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() {
                folders.push(path);
                continue;
            }
            if !ty.is_file() || path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path)?;
            let relative = path.strip_prefix(root)?;
            for captures in literal.captures_iter(&source) {
                let id = &captures[1];
                if let Some(first) = seen.insert(id.to_owned(), relative.to_owned()) {
                    anyhow::bail!("duplicate historical ID {id}: {} and {}", first.display(), relative.display());
                }
                let declared = manifest.remove(id)
                    .with_context(|| format!("unclassified historical declaration {id} in {}", relative.display()))?;
                ensure!(relative == Path::new(declared), "historical source mismatch: {id} in {} not {declared}", relative.display());
            }
        }
    }
    for (id, path) in manifest {
        ensure!(!root.join(path).try_exists()?, "historical declaration {id} missing from {path}");
        println!("retired source: {id} ({path}); expertise retained in source inventory");
    }
    Ok(())
}

fn check(out_dir: &Path, rendered: &BTreeMap<String, String>) -> Result<()> {
    ensure!(out_dir.try_exists()?,
        "{OUT_DIR} absent: no generated projection; {} native IDs remain registered", rendered.len());
    let mut stale = Vec::new();
    let mut frontmatter = BTreeMap::new();
    for entry in std::fs::read_dir(out_dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "md") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).context("invalid projection filename")?;
        let body = std::fs::read_to_string(&path)?;
        let definition = match generator::parse_agent_markdown(&body) {
            Ok(definition) => definition,
            Err(error) => {
                stale.push(format!("{stem}: invalid projection: {error}"));
                continue;
            }
        };
        let id = definition.name;
        if let Some(previous) = frontmatter.insert(id.clone(), stem.to_owned()) {
            stale.push(format!("duplicate frontmatter ID {id}: {previous}, {stem}"));
        }
        if stem != id {
            stale.push(format!("{stem}: frontmatter ID is {id}"));
        }
        match rendered.get(&id) {
            None => stale.push(format!("{id}: orphaned (not in catalog)")),
            Some(expected) if expected != &body => stale.push(format!("{id}: out of date")),
            Some(_) => {}
        }
    }
    for id in rendered.keys() {
        if !frontmatter.contains_key(id) {
            stale.push(format!("{id}: missing from generated frontmatter"));
        }
    }

    if stale.is_empty() {
        println!("{} agent definitions up to date", rendered.len());
        return Ok(());
    }

    stale.sort();
    anyhow::bail!("stale generated projection:\n  {}", stale.join("\n  "))
}

/// Render one descriptor as markdown in the layout `md_parser` expects:
/// YAML frontmatter (name, description, model) then `## Purpose`,
/// `## Capabilities`, `## Behavioral Traits`, `## Knowledge Base`.
fn render(d: &AgentDescriptor) -> String {
    let mut out = String::new();

    out.push_str("---\n");
    out.push_str(&format!("name: {}\n", yaml_scalar(&d.agent_type)));
    out.push_str(&format!("description: {}\n", yaml_scalar(&d.description)));
    out.push_str(&format!("model: {DEFAULT_MODEL}\n"));
    out.push_str(&format!("category: {:?}\n", d.category));
    out.push_str("generated: true\n");
    out.push_str("---\n\n");

    out.push_str(&format!("# {}\n\n", d.name));
    out.push_str(
        "<!-- Generated from crates/op-agents/src/agent_catalog.rs. Do not edit by hand;\n     \
         edit the agent's Rust implementation and re-run gen-agent-defs. -->\n\n",
    );

    out.push_str("## Purpose\n\n");
    out.push_str(&format!("{}\n\n", d.description));

    out.push_str("## Capabilities\n\n");
    if d.operations.is_empty() {
        out.push_str("_No operations declared._\n\n");
    } else {
        for op in &d.operations {
            match d.schema_for(op) {
                Some(schema) => match op_detail(&schema.description, &d.description, op) {
                    Some(detail) => out.push_str(&format!("- {op} — {detail}\n")),
                    None => out.push_str(&format!("- {op}\n")),
                },
                None => out.push_str(&format!("- {op}\n")),
            }
        }
        out.push('\n');
    }

    out.push_str("## Behavioral Traits\n\n");
    out.push_str(&format!("- Category: {:?}\n", d.category));
    out.push_str(&format!("- Agent type: {}\n\n", d.agent_type));

    out.push_str("## Knowledge Base\n\n");
    for op in &d.operations {
        if let Some(schema) = d.schema_for(op) {
            out.push_str(&format!(
                "- `{}` input: {}\n",
                op,
                compact_json(&schema.input_schema)
            ));
        }
    }
    if d.operations.is_empty() {
        out.push_str("- _None._\n");
    }

    out
}

/// Per-operation schema descriptions are built as
/// `"<agent description> — <detail>"`, so reprinting them whole repeats the
/// agent blurb on every bullet. Keep only the part that distinguishes the
/// operation, and drop it entirely when nothing is left.
fn op_detail(schema_description: &str, agent_description: &str, op: &str) -> Option<String> {
    let trim_noise = |s: &str| s.trim_start_matches([' ', '—', '-']).trim().to_string();

    let mut detail = trim_noise(
        schema_description
            .strip_prefix(agent_description)
            .unwrap_or(schema_description),
    );
    // The remainder usually restates the operation name; the bullet already has it.
    detail = trim_noise(detail.strip_prefix(op).unwrap_or(&detail));

    (!detail.is_empty() && detail != agent_description).then_some(detail)
}

/// Quote a YAML scalar when it contains anything that would change the parse.
fn yaml_scalar(s: &str) -> String {
    let needs_quoting = s.is_empty()
        || s.contains([':', '#', '\n', '"', '\'', '{', '}', '[', ']', ','])
        || s.starts_with(' ')
        || s.ends_with(' ');

    if needs_quoting {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

/// One-line JSON so a schema never breaks the markdown list item.
/// `simd_json`'s owned `Value` renders as compact JSON via `Display`.
fn compact_json(v: &simd_json::OwnedValue) -> String {
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_projection_is_distinct_from_an_empty_projection() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("generated");
        let rendered = BTreeMap::from([("rust-pro".to_owned(), String::new())]);
        assert!(check(&out, &rendered).unwrap_err().to_string().contains("absent"));
        std::fs::create_dir(&out).unwrap();
        assert!(check(&out, &rendered).unwrap_err().to_string().contains("missing from generated frontmatter"));
    }

    #[test]
    fn correct_filenames_do_not_hide_a_duplicated_intent() {
        let root = tempfile::tempdir().unwrap();
        let markdown = |id: &str| format!("---\nname: {id}\ndescription: Help with Go\n---\n\n");
        let rendered = BTreeMap::from([
            ("go-pro".to_owned(), markdown("go-pro")),
            ("golang-pro".to_owned(), markdown("golang-pro")),
        ]);
        for id in rendered.keys() {
            std::fs::write(root.path().join(format!("{id}.md")), &rendered["go-pro"]).unwrap();
        }
        let error = check(root.path(), &rendered).unwrap_err().to_string();
        assert!(error.contains("duplicate frontmatter ID go-pro"));
        assert!(error.contains("golang-pro: missing from generated frontmatter"));
    }
}

/// Walk up from the manifest dir to the workspace root (the dir holding `.agents`).
fn repo_root() -> Result<PathBuf> {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if dir.join(".agents").exists() {
            return Ok(dir);
        }
        if !dir.pop() {
            anyhow::bail!("could not locate workspace root containing .agents/");
        }
    }
}
