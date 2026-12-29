fn main() {
    // The Windows main thread defaults to 1 MiB. Key expansion still needs
    // temporary polynomial buffers, especially in unoptimized builds.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo::rustc-link-arg-bin=horon-network=/STACK:8388608");
    }
}
