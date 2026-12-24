use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../api/proto/v1alpha1");
    println!("cargo:rerun-if-changed={root}");
    let files = protox::compile(["config.proto"], [root])?;
    // The integration tests implement the agent, so they need the server code.
    let tests = PathBuf::from(std::env::var("OUT_DIR")?).join("server");
    std::fs::create_dir_all(&tests)?;
    let builder =
        || tonic_prost_build::configure().extern_path(".laminar.v1alpha1", "::lattice::proto");
    builder().build_server(false).compile_fds(files.clone())?;
    builder()
        .build_client(false)
        .out_dir(tests)
        .compile_fds(files)?;
    Ok(())
}
