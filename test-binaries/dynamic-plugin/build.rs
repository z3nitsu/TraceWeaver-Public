use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let source = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"))
        .join("src/plugin.c");
    println!("cargo:rerun-if-changed={}", source.display());

    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("target OS");
    let filename = match target_os.as_str() {
        "linux" => "libtw_test_dynamic_plugin.so",
        "windows" => "tw_test_dynamic_plugin.dll",
        _ => return,
    };
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("build output directory"));
    let profile_dir = out_dir
        .ancestors()
        .nth(3)
        .expect("Cargo profile output directory");
    let intermediate = out_dir.join(filename);

    // Keep the inert dynamic fixture available on musl too; rustc does not
    // support Rust cdylibs for that target. Its only loaded symbol is a C marker.
    let mut build = cc::Build::new();
    build.file(&source);
    let compiler = build.get_compiler();
    let mut command = compiler.to_command();
    command.current_dir(&out_dir);
    if compiler.is_like_msvc() {
        command
            .arg("/LD")
            .arg(format!("/Fe{}", intermediate.display()))
            .arg(format!("/Fo{}", out_dir.join("plugin.obj").display()))
            .arg(&source)
            .arg("/link")
            .arg(format!("/IMPLIB:{}", out_dir.join("plugin.lib").display()));
    } else {
        command
            .arg("-shared")
            .arg("-fPIC")
            .arg(&source)
            .arg("-o")
            .arg(&intermediate);
    }
    let result = command
        .output()
        .expect("start C compiler for fixture plugin");
    if !result.status.success() {
        panic!(
            "C compiler failed to build fixture plugin: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fs::create_dir_all(profile_dir).expect("create Cargo profile output directory");
    fs::copy(&intermediate, profile_dir.join(filename)).expect("publish fixture plugin artifact");
}
