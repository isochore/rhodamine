//! The node proxy of Rhodamine.

#[cfg(target_os = "linux")]
mod daemon;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    daemon::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the wire proxy operates only on Linux");
    std::process::exit(1);
}
