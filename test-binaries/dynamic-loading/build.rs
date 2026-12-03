fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        println!("cargo:rustc-link-arg-bin=tw-test-dynamic-loading=/EXPORT:traceweaver_transform");
        println!("cargo:rustc-link-arg-bin=tw-test-dynamic-loading=/EXPORT:traceweaver_consume");
    } else if os == "windows" {
        println!("cargo:rustc-link-arg-bin=tw-test-dynamic-loading=-Wl,--export-all-symbols");
    } else if os == "linux" {
        println!("cargo:rustc-link-arg-bin=tw-test-dynamic-loading=-Wl,--export-dynamic");
    }
}
