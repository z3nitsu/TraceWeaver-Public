# Inspecting a saved bundle

These commands read a saved TraceWeaver bundle. They do not start the recorded program or connect to a Hub or Node.

From the source root, set `TW_CLI` to the built CLI and `BUNDLE` to a directory containing `manifest.json` and `events.jsonl`. Treat a bundle and its output as private because they can contain file paths and observed text.

```bash
set -euo pipefail
umask 077
TW_CLI="$PWD/target/release/tw-cli"
BUNDLE="$HOME/path/to/saved-bundle"
test -x "$TW_CLI"
"$TW_CLI" inspect "$BUNDLE"
```

## Read the records

`report` prints a readable summary and collection status. `records` writes one JSON object per line. `diagnostics` prints stored diagnostic messages. It does not show behavior that collection could not observe.

```bash
"$TW_CLI" report "$BUNDLE"
"$TW_CLI" records "$BUNDLE"
"$TW_CLI" diagnostics "$BUNDLE"
"$TW_CLI" support-summary "$BUNDLE"
```

`support-summary` emits a compact JSON summary with the saved completion flag, record counts, and bundle content digest. An `INCOMPLETE` report means collection did not finish normally. The saved records remain available for inspection.

## Export for Ghidra

Choose a new output file outside the bundle. The export reads the bundle and writes JSON for the Ghidra scripts in this source tree.

```bash
EXPORT="$HOME/traceweaver-ghidra-export.json"
test ! -e "$EXPORT"
test ! -L "$EXPORT"
"$TW_CLI" export-ghidra "$BUNDLE" --output "$EXPORT"
```

Use an operator-managed Ghidra, PyGhidra, and JDK setup. Start Ghidra through its Python-enabled PyGhidra launcher, then open the binary that matches the bundle in CodeBrowser. In Script Manager, add the source tree's `integrations/ghidra/scripts` directory if the TraceWeaver scripts are not listed. Run `TraceWeaverImport.py` and select the JSON export in its file chooser.

The importer verifies the open binary's SHA-256 and maps locations using module identity and relative addresses. Locations that cannot be verified remain unresolved. A call return linked in replay can remain unresolved in the static view even when its entry bookmark is saved. Save and reopen the Ghidra project to confirm its saved analysis state.

The source distribution includes reference requirement files [for Python/Frida on Linux x86-64 glibc](../compat/python-frida/requirements-linux-x86_64-glibc-reference.txt) and [for PyGhidra on Linux x86-64 with CPython 3.12](../integrations/ghidra/requirements-pyghidra-3.1.0-cp312-linux-x86_64.txt). They identify package versions and wheel hashes. They do not include wheels or certify another interpreter, architecture, or host.
