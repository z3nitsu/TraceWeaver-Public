# Linux source-build compatibility

This guide covers building the Rust CLI and Hub from source and inspecting saved bundles. It does not describe a binary kit, an installed prefix, or a system service.

## Build requirements

Use an x86-64 GNU/Linux host and the native Rust target `x86_64-unknown-linux-gnu`. The workspace `Cargo.toml` declares Rust 1.88 as its minimum. The recorded Linux build reference used rustc 1.98.1 and Cargo 1.98.1. The repository does not pin an exact compiler in a `rust-toolchain.toml` file.

The build needs a C compiler and linker, CMake, and a CMake generator/build tool for locked native dependencies. The Hub build uses the locked vendored `protoc-bin-vendored` package. You do not need to install a system `protoc` for that build. Every locked crate needed for the Linux target, including host build dependencies, must already be in the local Cargo cache for an offline build.

If the cache is not populated, an optional preparation step is:

```bash
cargo fetch --locked --target x86_64-unknown-linux-gnu
```

Run that step separately in an environment allowed to access the configured Cargo registries. It prepares the cache. It is not part of the offline build.

From the source root, build as your ordinary user:

```bash
cargo build --locked --offline --release -p tw-cli -p tw-hub
```

With Cargo's default target directory, outputs are `target/release/tw-cli` and `target/release/tw-hub`. A set `CARGO_TARGET_DIR` changes their location. Use `--help` on either executable to see its commands. A successful compile alone does not establish runtime compatibility for another distribution or kernel. A minimum glibc version and musl runtime support are not specified.

To run the portable core and ingest library tests from the source root, use the same populated cache:

```bash
cargo test --locked --offline -p tw-core -p tw-ingest --lib
```

The [Linux support descriptor](linux-support.json) lists component requirements and limitations for this source distribution.

## Optional runtime tools

Saved-bundle inspection uses the Rust CLI and does not require Python, Frida, Ghidra, or PyGhidra. Capture and analysis tools are separate operator-managed software. The source distribution includes a [Linux x86-64 glibc Frida reference lock](../compat/python-frida/requirements-linux-x86_64-glibc-reference.txt) and a [PyGhidra reference lock](../integrations/ghidra/requirements-pyghidra-3.1.0-cp312-linux-x86_64.txt). These files do not include wheels or establish support outside their named reference environments. Ghidra and a compatible JDK are supplied and managed separately by the operator.

## Remote connection scope

An earlier reference build had one verified two-machine connection over direct private Tailscale. Direct LAN, Windows forwarding, and general Internet reachability await separate verification. This source workflow does not configure network routes.

See [Inspecting a saved bundle](first-run.md) for the saved-trace workflow using the source-built CLI and source-tree Ghidra scripts. See the project [license scope](../LICENSE.md), [GPL-3.0-or-later text](../LICENSES/GPL-3.0-or-later.txt), and [third-party notices](../THIRD-PARTY.md) for license and notice information.
