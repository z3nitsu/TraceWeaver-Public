# Third-party components

This source tree includes TraceWeaver's Rust crates, protocol definitions, integration scripts, test sources and operator guides. It also carries the standard GPL text with the Free Software Foundation's copyright notice. [First-party license](LICENSE.md)

## Cargo dependencies and generated files

The [Cargo lockfile](Cargo.lock) identifies registry packages by version, source and archive checksum. The source tree contains dependency declarations and resolution metadata. Cargo reads the dependency source from the builder's cache or configured registry. Each package retains its upstream terms and copyright notices.

The [Hub build script](crates/tw-hub/build.rs) uses Tonic and a platform-specific Protocol Buffers compiler supplied by the `protoc-bin-vendored` dependency. It generates Rust bindings under Cargo's build directory from TraceWeaver's protocol definitions. The compiler, crate archives, generated bindings, Rust toolchain and linked application binaries are separate build inputs or outputs.

## Optional integrations

Frida, Ghidra, PyGhidra, JPype, Python and a compatible Java installation are managed separately by the operator. The [Frida reference requirements](compat/python-frida/requirements-linux-x86_64-glibc-reference.txt) and [PyGhidra reference requirements](integrations/ghidra/requirements-pyghidra-3.1.0-cp312-linux-x86_64.txt) identify external packages by version and wheel hash. Their distributors' licenses and notices continue to apply. [Linux requirements](docs/linux-compatibility.md)
