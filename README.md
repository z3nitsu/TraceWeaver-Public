# TraceWeaver for Linux

This source distribution builds the TraceWeaver CLI and Hub for Linux. Use the source-built CLI to inspect a saved trace without starting its recorded program, a Hub, or a Node.

## Build from source

Build from the source root with Rust and Cargo, a C compiler and linker, CMake, and the native build tools required by locked dependencies. The workspace declares Rust 1.88 as its minimum. The recorded Linux build reference used rustc and Cargo 1.98.1. This reference describes that build environment and does not qualify a new build on every distribution or kernel.

The local Cargo cache must already contain every locked crate needed for the Linux target, including host build dependencies. With the default Cargo target directory, build both applications as an ordinary user:

```bash
cargo build --locked --offline --release -p tw-cli -p tw-hub
```

The executables are `target/release/tw-cli` and `target/release/tw-hub`. If `CARGO_TARGET_DIR` is set, Cargo uses that configured target directory instead. Check the available commands with:

```bash
target/release/tw-cli --help
target/release/tw-hub --help
```

This source workflow does not install the binaries or create a prebuilt kit. The executables remain in Cargo’s target directory.

For project license scope, see [LICENSE.md](LICENSE.md), the [GPL-3.0-or-later text](LICENSES/GPL-3.0-or-later.txt), and [THIRD-PARTY.md](THIRD-PARTY.md).

## Inspect a saved bundle

Follow [Inspecting a saved bundle](docs/first-run.md) to read local evidence and create a Ghidra export. Those steps do not start the recorded program or require live capture.

See [Linux compatibility and connection limits](docs/linux-compatibility.md#remote-connection-scope) before planning a remote workflow.
