//! Generates the desktop mount's gRPC protocol (design §3, "The desktop's
//! mount of its identity"). The bridge's door serves the same generated code.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/remote_mount.proto");
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/remote_mount.proto"], &["proto"])?;
    Ok(())
}
