//! The relay speaks the bridge's existing `operation.v1.PluginService`; it
//! defines no protocol of its own.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../op-grpc-bridge/proto/operation.proto";
    println!("cargo:rerun-if-changed={proto}");
    tonic_prost_build::configure().compile_protos(&[proto], &["../op-grpc-bridge/proto"])?;
    Ok(())
}
