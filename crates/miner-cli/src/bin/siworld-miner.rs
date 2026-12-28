#![forbid(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "../linux.rs"]
mod linux;

fn main() {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let result = linux::run();
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let result: Result<(), String> = Err("This executable requires Linux x86-64 or ARM64".into());
    if let Err(error) = result {
        eprintln!("{error}");
        // The supervisor must not repeat a start that asks for a person.
        std::process::exit(if error.contains("do not retry") {
            78
        } else {
            1
        });
    }
}
