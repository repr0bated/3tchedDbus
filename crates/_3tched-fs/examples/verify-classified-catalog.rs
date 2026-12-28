//! Verify a classified sealed catalog with the same bounded schema-only
//! decoder used by 3tchedFS, without mounting or reading state.
use _3tched_fs::{model::StateValueScope, source::SourceCatalog};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;
use std::path::PathBuf;
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let catalog=PathBuf::from(args.next().context("catalog path")?);
    let plugin_count:usize=args.next().context("expected plugin count")?.parse()?;
    let field_count:usize=args.next().context("expected field count")?.parse()?;
    let source=SourceCatalog::new(&catalog,catalog.join("no-live-state"));
    let snapshot=source.capture_schema_only()?;
    ensure!(snapshot.objects.len()==plugin_count,"plugin count differs");
    let mut paths=BTreeSet::new();
    let mut groups=0usize;
    for (plugin,obj) in &snapshot.objects {
        ensure!(obj.value_scope==StateValueScope::SchemaOnly && obj.value.is_null(),"unexpected state capture");
        for label in obj.schema.field_classifications.values() {
            label.validate().map_err(anyhow::Error::msg)?;
            ensure!(label.review_required,"candidate classification claims review");
            groups+=1;
            for target in &label.targets {
                ensure!(paths.insert((plugin.clone(),target.clone())),"duplicate classified path");
            }
        }
    }
    for (plugin,obj) in &snapshot.objects {
        let Some(labels)=&obj.schema.field_labels else { continue };
        ensure!(obj.schema.field_classifications.is_empty(),"{plugin} carries both label versions");
        labels.validate().map_err(anyhow::Error::msg)?;
        groups+=labels.labels.len();
        for target in labels.labels.iter().flat_map(|l|&l.targets) {
            ensure!(paths.insert((plugin.clone(),target.clone())),"duplicate labelled path");
        }
    }
    ensure!(paths.len()==field_count,"classified path count differs");
    println!("SCHEMA_ONLY_CATALOG_VERIFIED plugins={} groups={} paths={} hash={}",snapshot.objects.len(),groups,paths.len(),snapshot.catalog_hash);
    Ok(())
}
