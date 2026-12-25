fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../api/proto/v1alpha1";
    println!("cargo:rerun-if-changed={root}");
    prost_build::Config::new()
        .btree_map(["."])
        .skip_debug(["Credential"])
        .compile_fds(protox::compile(["config.proto"], [root])?)?;
    Ok(())
}
