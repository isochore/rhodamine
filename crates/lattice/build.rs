fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../api/proto/v1alpha1");
    println!("cargo:rerun-if-changed={root}");
    prost_build::Config::new()
        .btree_map(["."])
        .compile_fds(protox::compile(["config.proto"], [root])?)?;
    Ok(())
}
