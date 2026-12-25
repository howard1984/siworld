#![forbid(unsafe_code)]

#[cfg(feature = "linux-updater")]
#[path = "build/update_root.rs"]
mod update_root;

fn main() {
    const FORMAL: &str = "SIWORLD_LINUX_FORMAL_BUILD";
    println!("cargo:rerun-if-env-changed={FORMAL}");
    if let Some(mode) = std::env::var_os(FORMAL) {
        assert!(
            mode == "1"
                && cfg!(feature = "linux-update-production")
                && !cfg!(feature = "linux-update-fixture"),
            "Formal Linux packaging requires the production updater and prohibits fixtures"
        );
    }
    #[cfg(feature = "linux-updater")]
    update_root::build().unwrap_or_else(|error| panic!("Linux update root: {error}"));
}
