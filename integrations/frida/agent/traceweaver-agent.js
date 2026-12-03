"use strict";

const AGENT_VERSION = "0.1.0";
const MAX_STRING_BYTES = 4096;
const MAX_MEMORY_BYTES = 1024;
const MAX_CALL_STACK_FRAMES = 16;
const MAX_ACTIVE_MODULES = 4096;
const MAX_MESSAGE_BYTES = 16384;
const targetSha256 = __TW_TARGET_SHA256__;
const productMode = __TW_PRODUCT_MODE__;
const redactionPolicy = __TW_REDACTION_POLICY__;
const enabledFeatures = __TW_ENABLED_FEATURES__;
const KNOWN_FEATURES = [
  "calls.selected", "dynamic_resolution", "files.write", "memory.change",
  "modules.lifecycle", "network.connect", "permissions.transition", "process.spawn",
  "registry.write", "strings.transform"
];
const SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY = "selected-call-input-buffer-v1";
const STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY = "string-transformed-metadata-only-v1";
if (redactionPolicy !== null
    && redactionPolicy !== SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY
    && redactionPolicy !== STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY) {
  throw new Error("unsupported TraceWeaver redaction policy");
}
if (enabledFeatures !== null && (!Array.isArray(enabledFeatures)
    || enabledFeatures.some((name, index) => !KNOWN_FEATURES.includes(name)
      || (index > 0 && enabledFeatures[index - 1] >= name)))) {
  throw new Error("invalid managed feature selection");
}
function featureEnabled(name) {
  return enabledFeatures === null || enabledFeatures.includes(name);
}
let sequence = 0;
let moduleObserver = null;

function utf8ByteLength(value) {
  let length = 0;
  for (const symbol of value) {
    const codePoint = symbol.codePointAt(0);
    if (codePoint <= 0x7f) length += 1;
    else if (codePoint <= 0x7ff) length += 2;
    else if (codePoint <= 0xffff) length += 3;
    else length += 4;
  }
  return length;
}

function nativeLength(value) {
  const hex = value.toString();
  const approximate = parseInt(hex, 16);
  return {
    // Only use this approximation for comparisons with small capture bounds.
    forBounds: approximate,
    requested: Number.isSafeInteger(approximate)
      ? { status: "known", bytes: approximate }
      : { status: "unavailable", reason: "native length " + hex + " exceeds exact JSON-number range" }
  };
}

function bytesToHex(buffer, length) {
  const bytes = new Uint8Array(buffer, 0, length);
  let output = "";
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, "0");
  }
  return output;
}

function captureCallStack(context, mainModule) {
  try {
    const addresses = Thread.backtrace(context, Backtracer.ACCURATE);
    const selected = addresses.slice(0, MAX_CALL_STACK_FRAMES);
    if (selected.length === 0) {
      return {
        availability: {
          status: "unavailable",
          reason: "unwinder returned no frames"
        },
        truncated: false,
        frames: []
      };
    }
    const frames = selected.map((address) => {
      const runtimeModule = Process.findModuleByAddress(address);
      if (runtimeModule === null) {
        return { runtime_address: address.toString() };
      }
      const module = {
        name: runtimeModule.name,
        path: runtimeModule.path,
        base_address: runtimeModule.base.toString(),
        size: runtimeModule.size
      };
      if (runtimeModule.base.toString() === mainModule.base.toString()) {
        module.sha256 = targetSha256;
      }
      return { runtime_address: address.toString(), module };
    });
    return {
      availability: { status: "captured" },
      truncated: addresses.length > frames.length,
      frames
    };
  } catch (error) {
    return {
      availability: {
        status: "unavailable",
        reason: String(error).slice(0, 256)
      },
      truncated: false,
      frames: []
    };
  }
}

function emitDiagnostic(message) {
  send({
    protocol_version: 2,
    message_type: "traceweaver.diagnostic",
    payload: { message: String(message) }
  });
}

function sendBoundedEvent(message) {
  if (utf8ByteLength(JSON.stringify(message)) > MAX_MESSAGE_BYTES) {
    emitDiagnostic("event " + message.payload.event_type + " exceeds transport limit; observation unavailable");
    return false;
  }
  send(message);
  return true;
}

function observeModules(mainModule) {
  const active = new Map();
  function emit(eventType, module) {
    const message = {
      protocol_version: 2,
      message_type: "traceweaver.event",
      payload: {
        event_type: eventType,
        sequence: sequence + 1,
        observed_at: new Date().toISOString(),
        agent_version: AGENT_VERSION,
        process_id: Process.id,
        module
      }
    };
    if (utf8ByteLength(JSON.stringify(message)) > MAX_MESSAGE_BYTES) {
      emitDiagnostic("module lifecycle snapshot exceeds transport limit; event unavailable");
      return false;
    }
    send(message);
    sequence++;
    return true;
  }
  const callbacks = {
    onAdded(runtimeModule) {
      const base = runtimeModule.base.toString();
      if (active.has(base)) {
        emitDiagnostic("duplicate active module callback; snapshot not replaced");
        return;
      }
      if (active.size >= MAX_ACTIVE_MODULES) {
        emitDiagnostic("active module tracking limit reached; load unavailable");
        return;
      }
      const snapshot = {
        name: runtimeModule.name,
        path: runtimeModule.path,
        base_address: base,
        size: runtimeModule.size
      };
      if (base === mainModule.base.toString() && runtimeModule.path === mainModule.path) {
        snapshot.sha256 = targetSha256;
      }
      if (emit("module_loaded", snapshot)) active.set(base, snapshot);
    },
    onRemoved(runtimeModule) {
      const base = runtimeModule.base.toString();
      const snapshot = active.get(base);
      // Loads omitted at a declared limit have no matching evidence to unload.
      if (snapshot === undefined) return;
      if (emit("module_unloaded", snapshot)) active.delete(base);
    }
  };
  if (typeof Process.attachModuleObserver !== "function") {
    callbacks.onAdded(mainModule);
    emitDiagnostic("module observer unavailable; only main-module snapshot captured");
    return null;
  }
  return Process.attachModuleObserver(callbacks);
}

function installConsumer(mainModule) {
  // This explicit fixture plan is only decoded for known 64-bit C ABIs.
  if (Process.arch !== "x64" || !["linux", "windows"].includes(Process.platform)) return;
  let address;
  try {
    const matches = mainModule.enumerateExports().filter(entry =>
      entry.name === "traceweaver_consume" && entry.type === "function");
    if (matches.length !== 1) return; // Optional fixture export.
    address = matches[0].address;
  } catch (error) {
    emitDiagnostic("consumer export enumeration unavailable");
    return;
  }
  let pending = 0;
  function emit(context, data) {
    const message = {
      protocol_version: 2, message_type: "traceweaver.event",
      payload: {
        ...context, event_type: "call_observed", sequence: sequence + 1,
        observed_at: new Date().toISOString(), agent_version: AGENT_VERSION, data
      }
    };
    if (utf8ByteLength(JSON.stringify(message)) > MAX_MESSAGE_BYTES) {
      emitDiagnostic("selected-call envelope exceeds transport limit; phase unavailable");
      return null;
    }
    send(message);
    return ++sequence;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.twEntry = null;
      if (pending >= 4096) {
        emitDiagnostic("selected-call tracking limit reached; invocation unavailable");
        return;
      }
      this.twCall = {
        process_id: Process.id, thread_id: Process.getCurrentThreadId(),
        hook_name: "traceweaver_consume",
        abi: Process.platform === "windows" ? "win64" : "sysv64",
        pointer_width_bits: 64, runtime_address: address.toString(),
        module: {
          name: mainModule.name, path: mainModule.path,
          base_address: mainModule.base.toString(), size: mainModule.size,
          sha256: targetSha256
        }
      };
      // Preserve native values as hex. Approximate Number conversion is used
      // only to select a read bound <=1024, never for serialized scalar values.
      const requested = args[1].toString();
      const length = Math.min(parseInt(requested, 16), MAX_MEMORY_BYTES);
      let buffer;
      if (redactionPolicy === SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY) {
        // This policy deliberately omits the buffer before any pointer read.
        buffer = {
          status: "redacted", requested_length: requested,
          policy: SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY
        };
      } else {
        try {
          const bytes = length === 0 ? new ArrayBuffer(0) : args[0].readByteArray(length);
          buffer = {
            status: "captured", requested_length: requested, captured_length: length,
            bytes_hex: bytesToHex(bytes, length),
            truncated: parseInt(requested, 16) > length
          };
        } catch (error) {
          buffer = { status: "unavailable", requested_length: requested, reason: "input buffer read failed" };
        }
      }
      this.twEntry = emit(this.twCall, {
        phase: "enter",
        arguments: {
          plan_id: "consume-v1", pointer_width_bits: 64,
          selected: [
            { index: 0, scalar: { kind: "pointer", width_bits: 64,
              capture: { status: "captured", value: args[0].toString() } }, buffer },
            { index: 1, scalar: { kind: "unsigned", width_bits: 64,
              capture: { status: "captured", value: requested } } }
          ]
        },
        call_stack: captureCallStack(this.context, mainModule)
      });
      if (this.twEntry !== null) pending++;
    },
    onLeave(result) {
      if (this.twEntry === null) return;
      try {
        emit(this.twCall, {
          phase: "return", entry_sequence: this.twEntry,
          value: { kind: "unsigned", width_bits: 32,
            capture: { status: "captured", value: "0x" + result.toUInt32().toString(16) } }
        });
      } finally { pending--; }
    }
  });
}

const SELECTED_CALLS_PROFILE_SHA256 = "53e5a940127fcf67c39fbb99477ee113181d64072135eec846eb8cf85ef65098";
const PRODUCT_CALL_PLAN_ID = "selected-calls-v1-sysv64-u64-u32-v1";
let productConfigured = false;

function validateProductConfiguration(configuration) {
  const expectedKeys = [
    "abi", "elf_type", "executable_path", "export_name", "module_offset_hex",
    "profile_definition_sha256", "profile_name", "profile_schema_version",
    "profile_version", "target_sha256"
  ].sort();
  if (!configuration || typeof configuration !== "object"
      || JSON.stringify(Object.keys(configuration).sort()) !== JSON.stringify(expectedKeys)
      || configuration.profile_name !== "selected-calls-v1"
      || configuration.profile_version !== 1
      || configuration.profile_schema_version !== 1
      || configuration.profile_definition_sha256 !== SELECTED_CALLS_PROFILE_SHA256
      || configuration.target_sha256 !== targetSha256
      || configuration.abi !== "sysv64-u64-u32"
      || !["et_exec", "et_dyn_pie"].includes(configuration.elf_type)
      || typeof configuration.executable_path !== "string"
      || !configuration.executable_path.startsWith("/")
      || configuration.executable_path.includes("\0")
      || typeof configuration.export_name !== "string"
      || !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(configuration.export_name)
      || typeof configuration.module_offset_hex !== "string"
      || !/^[0-9a-f]{1,16}$/.test(configuration.module_offset_hex)) {
    throw new Error("invalid selected-calls product configuration");
  }
}

function installProductCall(mainModule, configuration, address) {
  let pending = 0;
  const listener = Interceptor.attach(address, {
    onEnter(args) {
      this.twEntry = null;
      if (pending >= 4096) {
        emitDiagnostic("selected-call tracking limit reached; invocation unavailable");
        return;
      }
      const context = {
        process_id: Process.id,
        thread_id: Process.getCurrentThreadId(),
        hook_name: configuration.export_name,
        abi: configuration.abi,
        pointer_width_bits: 64,
        runtime_address: address.toString(),
        module: {
          name: mainModule.name,
          path: mainModule.path,
          base_address: mainModule.base.toString(),
          size: mainModule.size,
          sha256: configuration.target_sha256
        }
      };
      // NativePointer formatting preserves every unsigned bit; no JS Number
      // conversion and no argument pointer reads are performed here.
      const value = args[0].toString();
      const event = {
        protocol_version: 2,
        message_type: "traceweaver.event",
        payload: {
          ...context,
          event_type: "call_observed",
          sequence: sequence + 1,
          observed_at: new Date().toISOString(),
          agent_version: AGENT_VERSION,
          data: {
            phase: "enter",
            arguments: {
              plan_id: PRODUCT_CALL_PLAN_ID,
              pointer_width_bits: 64,
              selected: [{
                index: 0,
                scalar: {
                  kind: "unsigned",
                  width_bits: 64,
                  capture: { status: "captured", value }
                }
              }]
            },
            call_stack: captureCallStack(this.context, mainModule)
          }
        }
      };
      if (sendBoundedEvent(event)) {
        this.twEntry = ++sequence;
        this.twContext = context;
        pending++;
      }
    },
    onLeave(result) {
      if (this.twEntry === null) return;
      try {
        const value = "0x" + result.toUInt32().toString(16);
        const returnSequence = sequence + 1;
        if (sendBoundedEvent({
          protocol_version: 2,
          message_type: "traceweaver.event",
          payload: {
            ...this.twContext,
            event_type: "call_observed",
            sequence: returnSequence,
            observed_at: new Date().toISOString(),
            agent_version: AGENT_VERSION,
            data: {
              phase: "return",
              entry_sequence: this.twEntry,
              value: { kind: "unsigned", width_bits: 32,
                capture: { status: "captured", value } }
            }
          }
        })) sequence = returnSequence;
      } finally {
        pending--;
      }
    }
  });
  return listener;
}

function configureProduct(configuration) {
  validateProductConfiguration(configuration);
  if (!productMode || productConfigured || Process.platform !== "linux"
      || Process.arch !== "x64") {
    throw new Error("selected-calls runtime is unsupported or already configured");
  }
  const mainModule = Process.mainModule;
  if (!mainModule || mainModule.path !== configuration.executable_path
      || typeof Process.attachModuleObserver !== "function") {
    throw new Error("verified main module or lifecycle observer is unavailable");
  }
  const matches = mainModule.enumerateExports().filter(entry =>
    entry.name === configuration.export_name && entry.type === "function");
  if (matches.length !== 1) {
    throw new Error("selected export is missing or ambiguous in the main module");
  }
  const address = matches[0].address;
  const offset = ptr("0x" + configuration.module_offset_hex);
  const expectedAddress = mainModule.base.add(offset);
  if (address.toString() !== expectedAddress.toString()) {
    throw new Error("runtime selected export disagrees with bounded static ELF facts");
  }
  const resolvedModule = Process.findModuleByAddress(address);
  const offsetFromBase = address.sub(mainModule.base);
  const normalizeOffset = (value) => value.toString().toLowerCase().replace(/^0x0+(?=[0-9a-f])/, "0x");
  if (resolvedModule === null
      || resolvedModule.base.toString() !== mainModule.base.toString()
      || resolvedModule.path !== mainModule.path
      || address.compare(mainModule.base) < 0
      || address.compare(mainModule.base.add(mainModule.size)) >= 0
      || normalizeOffset(offsetFromBase) !== normalizeOffset(offset)) {
    throw new Error("selected export address is outside the verified main module");
  }
  let listener = null;
  try {
    listener = installProductCall(mainModule, configuration, address);
    sendBoundedEvent({
      protocol_version: 2,
      message_type: "traceweaver.event",
      payload: {
        event_type: "session_started",
        sequence: ++sequence,
        observed_at: new Date().toISOString(),
        agent_version: AGENT_VERSION,
        process_id: Process.id,
        executable_path: mainModule.path
      }
    });
    moduleObserver = observeModules(mainModule);
    if (moduleObserver === null) {
      throw new Error("required module lifecycle observer was not installed");
    }
  } catch (error) {
    if (listener !== null) listener.detach();
    if (moduleObserver !== null) {
      try { moduleObserver.detach(); } catch (ignored) {}
      moduleObserver = null;
    }
    throw error;
  }
  productConfigured = true;
  return {
    status: "ready",
    export_name: configuration.export_name,
    abi: configuration.abi,
    target_sha256: configuration.target_sha256,
    module_path: mainModule.path,
    module_base: mainModule.base.toString(),
    module_size: mainModule.size,
    hook_address: address.toString()
  };
}

function installDynamicResolution(mainModule) {
  let address;
  try {
    const matches = mainModule.enumerateExports().filter(entry =>
      entry.name === "traceweaver_resolve_fixture_target" && entry.type === "function");
    if (matches.length !== 1) return;
    address = matches[0].address;
  } catch (error) {
    return;
  }
  Interceptor.attach(address, {
    onEnter() { this.twThreadId = Process.getCurrentThreadId(); },
    onLeave(result) {
      let outcome;
      try {
        const resolvedModule = result.isNull() ? null : Process.findModuleByAddress(result);
        outcome = resolvedModule === null
          ? { status: "unresolved", reason: "fixture marker address has no observed module" }
          : { status: "resolved", runtime_address: result.toString(), module: {
              name: resolvedModule.name, path: resolvedModule.path,
              base_address: resolvedModule.base.toString(), size: resolvedModule.size
            } };
      } catch (error) {
        outcome = { status: "unresolved", reason: "fixture marker resolution inspection failed" };
      }
      sendBoundedEvent({
        protocol_version: 2, message_type: "traceweaver.event",
        payload: {
          event_type: "dynamic_resolution", sequence: ++sequence,
          observed_at: new Date().toISOString(), agent_version: AGENT_VERSION,
          process_id: Process.id, thread_id: this.twThreadId,
          resolver_name: "traceweaver_resolve_fixture_target",
          resolver_runtime_address: address.toString(),
          resolver_module: {
            name: mainModule.name, path: mainModule.path,
            base_address: mainModule.base.toString(), size: mainModule.size, sha256: targetSha256
          },
          requested_module: "tw-test-dynamic-plugin",
          requested_symbol: "traceweaver_plugin_marker",
          result: outcome
        }
      });
    }
  });
}

function installPermissionTransition(mainModule) {
  let address;
  try {
    const matches = mainModule.enumerateExports().filter(entry =>
      entry.name === "traceweaver_transition_fixture_page" && entry.type === "function");
    if (matches.length !== 1) return;
    address = matches[0].address;
  } catch (error) {
    return;
  }
  // This explicit fixture boundary observes only its documented RW-to-read transition.
  Interceptor.attach(address, {
    onEnter() { this.twThreadId = Process.getCurrentThreadId(); },
    onLeave(result) {
      if (result.isNull()) return;
      sendBoundedEvent({
        protocol_version: 2, message_type: "traceweaver.event",
        payload: {
          event_type: "permission_transition", sequence: ++sequence,
          observed_at: new Date().toISOString(), agent_version: AGENT_VERSION,
          process_id: Process.id, thread_id: this.twThreadId,
          runtime_address: address.toString(),
          range_start: result.toString(), range_size: 64,
          before_protection: "read_write", after_protection: "read",
          module: {
            name: mainModule.name, path: mainModule.path,
            base_address: mainModule.base.toString(), size: mainModule.size, sha256: targetSha256
          }
        }
      });
    }
  });
}

function install() {
  const mainModule = Process.mainModule;
  sendBoundedEvent({
    protocol_version: 2,
    message_type: "traceweaver.event",
    payload: {
      event_type: "session_started",
      sequence: ++sequence,
      observed_at: new Date().toISOString(),
      agent_version: AGENT_VERSION,
      process_id: Process.id,
      executable_path: mainModule.path
    }
  });
  if (featureEnabled("modules.lifecycle")) moduleObserver = observeModules(mainModule);
  if (featureEnabled("calls.selected")) installConsumer(mainModule);
  if (featureEnabled("dynamic_resolution")) installDynamicResolution(mainModule);
  if (featureEnabled("permissions.transition")) installPermissionTransition(mainModule);
  if (featureEnabled("files.write")) installFileActivity(mainModule);
  if (featureEnabled("registry.write")) installRegistryWrite(mainModule);
  if (featureEnabled("network.connect")) installTcpConnect(mainModule);
  if (featureEnabled("process.spawn")) installProcessSpawn(mainModule);
  if (!featureEnabled("memory.change") && !featureEnabled("strings.transform")) return;
  let transformAddress;
  try {
    try {
      transformAddress = mainModule.getExportByName("traceweaver_transform");
    } catch (lookupError) {
      // Some ELF main executables expose the export table but fail loader lookup.
      // Require one exact function export from this module; never search another.
      const matches = mainModule.enumerateExports().filter(entry =>
        entry.name === "traceweaver_transform" && entry.type === "function");
      if (matches.length !== 1) throw lookupError;
      transformAddress = matches[0].address;
    }
  } catch (error) {
    emitDiagnostic("traceweaver_transform export was not found: " + error);
    return;
  }

  Interceptor.attach(transformAddress, {
    onEnter(args) {
      this.output = args[0];
      this.capacity = Math.min(nativeLength(args[1]).forBounds, MAX_STRING_BYTES);
      this.twThreadId = Process.getCurrentThreadId();
      this.callStack = captureCallStack(this.context, mainModule);
      this.beforeLength = featureEnabled("memory.change")
        ? Math.min(this.capacity, MAX_MEMORY_BYTES) : 0;
      this.beforeBytes = null;
      if (this.beforeLength > 0) {
        if (featureEnabled("memory.change")) try {
          this.beforeBytes = this.output.readByteArray(this.beforeLength);
        } catch (error) {
          emitDiagnostic("failed to read pre-call output buffer: " + error);
        }
      }
    },

    onLeave(result) {
      try {
        const reportedLength = nativeLength(result);
        const requestedLength = reportedLength.forBounds;
        const readableLength = Math.min(requestedLength, this.capacity, MAX_STRING_BYTES);
        const memoryLength = Math.min(
          requestedLength,
          this.beforeLength,
          MAX_MEMORY_BYTES
        );
        try {
          if (memoryLength > 0 && this.beforeBytes !== null) {
            const afterBytes = this.output.readByteArray(memoryLength);
            const beforeHex = bytesToHex(this.beforeBytes, memoryLength);
            const afterHex = bytesToHex(afterBytes, memoryLength);
            if (beforeHex !== afterHex) {
              sendBoundedEvent({
                protocol_version: 2,
                message_type: "traceweaver.event",
                payload: {
                  event_type: "memory_changed",
                  sequence: ++sequence,
                  observed_at: new Date().toISOString(),
                  agent_version: AGENT_VERSION,
                  runtime_address: transformAddress.toString(),
                  process_id: Process.id,
                  thread_id: this.twThreadId,
                  memory_address: this.output.toString(),
                  before_hex: beforeHex,
                  after_hex: afterHex,
                  requested_length: reportedLength.requested,
                  captured_length: memoryLength,
                  truncated: requestedLength > memoryLength,
                  redaction: { status: "none" },
                  availability: { status: "captured" },
                  call_stack: this.callStack,
                  module: {
                    name: mainModule.name,
                    path: mainModule.path,
                    base_address: mainModule.base.toString(),
                    size: mainModule.size,
                    sha256: targetSha256
                  }
                }
              });
            }
          }
        } catch (error) {
          emitDiagnostic("failed to read post-call memory snapshot: " + error);
        }
        if (featureEnabled("strings.transform")) {
        try {
        const stringRedacted = redactionPolicy === STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY;
        // This policy deliberately omits the transformed string before any read.
        const transformedString = stringRedacted ? "" : this.output.readUtf8String(readableLength);
        const capturedLength = stringRedacted ? 0 : utf8ByteLength(transformedString);
        sendBoundedEvent({
          protocol_version: 2,
          message_type: "traceweaver.event",
          payload: {
            event_type: "string_transformed",
            sequence: ++sequence,
            observed_at: new Date().toISOString(),
            agent_version: AGENT_VERSION,
            runtime_address: transformAddress.toString(),
            process_id: Process.id,
            thread_id: this.twThreadId,
            transformed_string: transformedString,
            truncated: stringRedacted ? false : requestedLength > capturedLength,
            requested_length: reportedLength.requested,
            captured_length: capturedLength,
            redaction: stringRedacted
              ? { status: "applied", policy: STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY }
              : { status: "none" },
            availability: { status: "captured" },
            call_stack: this.callStack,
            module: {
              name: mainModule.name,
              path: mainModule.path,
              base_address: mainModule.base.toString(),
              size: mainModule.size,
              sha256: targetSha256
            }
          }
        });
        } catch (error) {
          emitDiagnostic("failed to read transformed output: " + error);
        }
        }
      } catch (error) {
        emitDiagnostic("failed to process transform observation: " + error);
      }
    }
  });
}

function moduleSnapshotForAddress(address, mainModule) {
  const runtimeModule = Process.findModuleByAddress(address);
  if (runtimeModule === null) return null;
  const snapshot = {
    name: runtimeModule.name,
    path: runtimeModule.path,
    base_address: runtimeModule.base.toString(),
    size: runtimeModule.size
  };
  if (runtimeModule.base.toString() === mainModule.base.toString()
      && runtimeModule.path === mainModule.path) {
    snapshot.sha256 = targetSha256;
  }
  return snapshot;
}

function installFileActivity(mainModule) {
  // The first producer is intentionally Windows-only and WriteFile-only.
  // CreateFileW and CloseHandle exist solely to maintain bounded path context.
  if (Process.platform !== "windows") return;
  const MAX_FILE_HANDLES = 4096;
  const MAX_FILE_PATH_UTF16_CODE_UNITS = 1024;
  const handles = new Map();

  function resolveKernelExport(name) {
    for (const moduleName of ["KernelBase.dll", "kernel32.dll"]) {
      try {
        return Process.getModuleByName(moduleName).getExportByName(name);
      } catch (error) {
        // The next module may own a forwarded export on this Windows version.
      }
    }
    return null;
  }

  function handleKey(handle) {
    return handle.toString();
  }

  function invalidHandle(handle) {
    const value = handleKey(handle).toLowerCase();
    return handle.isNull() || value === "0xffffffffffffffff" || value === "0xffffffff";
  }

  function capturedPath(pointer) {
    if (pointer.isNull()) return null;
    try {
      const path = pointer.readUtf16String(MAX_FILE_PATH_UTF16_CODE_UNITS);
      if (path === null || path.trim().length === 0) return null;
      const capturedLength = utf8ByteLength(path);
      if (capturedLength > MAX_STRING_BYTES) return null;
      let truncated = false;
      try {
        truncated = pointer.add(MAX_FILE_PATH_UTF16_CODE_UNITS * 2).readU16() !== 0;
      } catch (error) {
        truncated = true;
      }
      return {
        path,
        requested_length: truncated
          ? { status: "unavailable", reason: "path exceeds bounded UTF-16 capture" }
          : { status: "known", bytes: capturedLength },
        captured_length: capturedLength,
        truncated,
        redaction: { status: "none" },
        availability: { status: "captured" }
      };
    } catch (error) {
      return null;
    }
  }

  const createAddress = resolveKernelExport("CreateFileW");
  const writeAddress = resolveKernelExport("WriteFile");
  const closeAddress = resolveKernelExport("CloseHandle");
  if (createAddress === null || writeAddress === null || closeAddress === null) {
    emitDiagnostic("bounded Windows file-write observation unavailable: required API export missing");
    return;
  }
  const writeModule = moduleSnapshotForAddress(writeAddress, mainModule);
  if (writeModule === null) {
    emitDiagnostic("bounded Windows file-write observation unavailable: WriteFile module unknown");
    return;
  }

  Interceptor.attach(createAddress, {
    onEnter(args) {
      this.twTarget = capturedPath(args[0]);
    },
    onLeave(result) {
      if (this.twTarget === null || invalidHandle(result)) return;
      const key = handleKey(result);
      if (!handles.has(key) && handles.size >= MAX_FILE_HANDLES) {
        emitDiagnostic("file-handle tracking limit reached; file write context unavailable");
        return;
      }
      // Reused handles replace prior context only after this create succeeds.
      handles.set(key, this.twTarget);
    }
  });

  Interceptor.attach(closeAddress, {
    onEnter(args) {
      this.twHandle = handleKey(args[0]);
    },
    onLeave(result) {
      if (!result.isNull()) handles.delete(this.twHandle);
    }
  });

  function emitWrite(threadId, target, requestedBytes, result) {
    const event = {
      protocol_version: 2,
      message_type: "traceweaver.event",
      payload: {
        event_type: "file_activity",
        sequence: sequence + 1,
        observed_at: new Date().toISOString(),
        agent_version: AGENT_VERSION,
        process_id: Process.id,
        thread_id: threadId,
        runtime_address: writeAddress.toString(),
        module: writeModule,
        operation: "write",
        target,
        requested_bytes: requestedBytes,
        result
      }
    };
    if (sendBoundedEvent(event)) sequence++;
  }

  Interceptor.attach(writeAddress, {
    onEnter(args) {
      this.twThreadId = Process.getCurrentThreadId();
      this.twTarget = handles.get(handleKey(args[0]));
      this.twBytesWritten = args[3];
      this.twOverlapped = args[4];
      this.twRequestedBytes = args[2].toUInt32();
      if (this.twTarget === undefined) {
        emitDiagnostic("WriteFile handle was not tracked; file activity unavailable");
      }
    },
    onLeave(result) {
      if (this.twTarget === undefined) return;
      if (!this.twOverlapped.isNull()) {
        emitDiagnostic("overlapped WriteFile is outside bounded file-write observation");
        return;
      }
      if (result.isNull()) {
        emitWrite(this.twThreadId, this.twTarget, this.twRequestedBytes, {
          status: "failed", reason: "WriteFile returned false"
        });
        return;
      }
      if (this.twBytesWritten.isNull()) {
        emitWrite(this.twThreadId, this.twTarget, this.twRequestedBytes, {
          status: "unavailable", reason: "WriteFile byte count pointer was null"
        });
        return;
      }
      try {
        emitWrite(this.twThreadId, this.twTarget, this.twRequestedBytes, {
          status: "success", written_bytes: this.twBytesWritten.readU32()
        });
      } catch (error) {
        emitWrite(this.twThreadId, this.twTarget, this.twRequestedBytes, {
          status: "unavailable", reason: "WriteFile byte count was unreadable"
        });
      }
    }
  });
}

function installRegistryWrite(mainModule) {
  // This producer is intentionally Windows-only and RegSetValueExW-only.
  // RegOpenKeyExW and RegCloseKey exist solely to maintain bounded key context.
  if (Process.platform !== "windows") return;
  const MAX_REGISTRY_HANDLES = 4096;
  const MAX_REGISTRY_TEXT_UTF16_CODE_UNITS = 1024;
  const handles = new Map();

  function resolveRegistryExport(name) {
    for (const moduleName of ["Advapi32.dll", "advapi32.dll"]) {
      try {
        return Process.getModuleByName(moduleName).getExportByName(name);
      } catch (error) {
        // The next spelling may resolve a forwarded export on this Windows version.
      }
    }
    return null;
  }

  function handleKey(handle) {
    try { return handle.toString(); } catch (error) { return null; }
  }

  function invalidHandle(handle) {
    if (handle === null || handle === undefined) return true;
    try {
      const value = handleKey(handle);
      return handle.isNull() || value === null
        || value.toLowerCase() === "0xffffffffffffffff"
        || value.toLowerCase() === "0xffffffff";
    } catch (error) {
      return true;
    }
  }

  function rootHive(handle) {
    const text = handleKey(handle);
    if (text === null) return null;
    let digits = text.toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]+$/.test(digits)) return null;
    digits = digits.slice(-8);
    const value = parseInt(digits, 16) >>> 0;
    return {
      0x80000000: "classes",
      0x80000001: "current_user",
      0x80000002: "local_machine",
      0x80000003: "users",
      0x80000004: "performance_data",
      0x80000005: "current_config"
    }[value] || null;
  }

  function statusCode(value) {
    try { return value.toUInt32() >>> 0; } catch (error) { return null; }
  }

  function statusReason(name, status) {
    return name + " returned status 0x" + status.toString(16);
  }

  function unavailableCapture(reason) {
    return {
      value: "",
      metadata: {
        requested_length: { status: "unavailable", reason },
        captured_length: 0,
        truncated: false,
        redaction: { status: "none" },
        availability: { status: "unavailable", reason }
      }
    };
  }

  function captureText(pointer, label, allowEmpty) {
    if (pointer === null || pointer === undefined) {
      return unavailableCapture(label + " pointer was unavailable");
    }
    try {
      if (pointer.isNull()) {
        if (!allowEmpty) return null;
        return {
          value: "",
          metadata: {
            requested_length: { status: "known", bytes: 0 },
            captured_length: 0,
            truncated: false,
            redaction: { status: "none" },
            availability: { status: "captured" }
          }
        };
      }
      const value = pointer.readUtf16String(MAX_REGISTRY_TEXT_UTF16_CODE_UNITS);
      if (value === null || (!allowEmpty && value.trim().length === 0)) return null;
      const capturedLength = utf8ByteLength(value);
      if (capturedLength > MAX_STRING_BYTES) {
        return unavailableCapture(label + " exceeds bounded UTF-16 capture");
      }
      // `readUtf16String(limit)` is already a bounded read. Do not probe a
      // second address after the capture: a short, NUL-terminated string can
      // end at a page boundary, where that probe is unreadable despite the
      // successful capture. An exact-limit result remains conservatively
      // marked as truncated because its terminator is outside the bounded
      // capture.
      const truncated = value.length >= MAX_REGISTRY_TEXT_UTF16_CODE_UNITS;
      return {
        value,
        metadata: {
          requested_length: truncated
            ? { status: "unavailable", reason: label + " exceeds bounded UTF-16 capture" }
            : { status: "known", bytes: capturedLength },
          captured_length: capturedLength,
          truncated,
          redaction: { status: "none" },
          availability: { status: "captured" }
        }
      };
    } catch (error) {
      return unavailableCapture(label + " read failed");
    }
  }

  const openAddress = resolveRegistryExport("RegOpenKeyExW");
  const setAddress = resolveRegistryExport("RegSetValueExW");
  const closeAddress = resolveRegistryExport("RegCloseKey");
  if (openAddress === null || setAddress === null || closeAddress === null) {
    emitDiagnostic("bounded Windows registry-write observation unavailable: required API export missing");
    return;
  }
  const setModule = moduleSnapshotForAddress(setAddress, mainModule);
  if (setModule === null) {
    emitDiagnostic("bounded Windows registry-write observation unavailable: RegSetValueExW module unknown");
    return;
  }

  Interceptor.attach(openAddress, {
    onEnter(args) {
      this.twRootHive = rootHive(args[0]);
      this.twKey = captureText(args[1], "registry key path", false);
      this.twResultHandlePointer = args[4];
    },
    onLeave(result) {
      const status = statusCode(result);
      if (status === null) {
        emitDiagnostic("RegOpenKeyExW returned an unreadable status; registry handle unavailable");
        return;
      }
      if (status !== 0) {
        emitDiagnostic(statusReason("RegOpenKeyExW", status));
        return;
      }
      if (this.twRootHive === null) {
        emitDiagnostic("RegOpenKeyExW root hive was unknown; registry context unavailable");
        return;
      }
      if (this.twKey === null || this.twKey.metadata.availability.status !== "captured") {
        emitDiagnostic("RegOpenKeyExW key path was unavailable; registry context unavailable");
        return;
      }
      let openedHandle;
      try {
        if (this.twResultHandlePointer === null || this.twResultHandlePointer === undefined
            || this.twResultHandlePointer.isNull()) {
          emitDiagnostic("RegOpenKeyExW result handle pointer was unavailable");
          return;
        }
        openedHandle = this.twResultHandlePointer.readPointer();
      } catch (error) {
        emitDiagnostic("RegOpenKeyExW result handle was unreadable");
        return;
      }
      if (invalidHandle(openedHandle)) {
        emitDiagnostic("RegOpenKeyExW returned an invalid handle; registry context unavailable");
        return;
      }
      const key = handleKey(openedHandle);
      if (key === null) {
        emitDiagnostic("RegOpenKeyExW handle identity was unavailable");
        return;
      }
      if (!handles.has(key) && handles.size >= MAX_REGISTRY_HANDLES) {
        emitDiagnostic("registry-handle tracking limit reached; registry write context unavailable");
        return;
      }
      // Reused handles replace prior context only after this open succeeds.
      handles.set(key, {
        root_hive: this.twRootHive,
        key_path: this.twKey.value,
        key_capture: this.twKey.metadata
      });
    }
  });

  Interceptor.attach(closeAddress, {
    onEnter(args) {
      this.twHandle = handleKey(args[0]);
    },
    onLeave(result) {
      const status = statusCode(result);
      if (status === null) {
        emitDiagnostic("RegCloseKey returned an unreadable status; registry context retained");
        return;
      }
      if (status !== 0) {
        emitDiagnostic(statusReason("RegCloseKey", status));
        return;
      }
      if (this.twHandle === null || !handles.delete(this.twHandle)) {
        emitDiagnostic("RegCloseKey handle was not tracked; registry context unavailable");
      }
    }
  });

  function emitRegistryWrite(threadId, context, valueCapture, result) {
    const event = {
      protocol_version: 2,
      message_type: "traceweaver.event",
      payload: {
        event_type: "registry_write",
        sequence: sequence + 1,
        observed_at: new Date().toISOString(),
        agent_version: AGENT_VERSION,
        process_id: Process.id,
        thread_id: threadId,
        runtime_address: setAddress.toString(),
        module: setModule,
        root_hive: context.root_hive,
        operation: "set_value",
        target: {
          key_path: context.key_path,
          value_name: valueCapture.value,
          key_capture: context.key_capture,
          value_capture: valueCapture.metadata
        },
        result
      }
    };
    if (sendBoundedEvent(event)) sequence++;
  }

  Interceptor.attach(setAddress, {
    onEnter(args) {
      this.twThreadId = Process.getCurrentThreadId();
      this.twContext = handles.get(handleKey(args[0]));
      if (this.twContext === undefined) {
        emitDiagnostic("RegSetValueExW handle was not tracked; registry write unavailable");
        return;
      }
      // lpData and cbData are intentionally ignored: registry value contents are never captured.
      this.twValue = captureText(args[1], "registry value name", true);
      if (this.twValue === null) this.twValue = unavailableCapture("registry value name unavailable");
    },
    onLeave(result) {
      if (this.twContext === undefined) return;
      const status = statusCode(result);
      if (status === null) {
        emitRegistryWrite(this.twThreadId, this.twContext, this.twValue, {
          status: "unavailable", reason: "RegSetValueExW returned an unreadable status"
        });
      } else if (status === 0) {
        emitRegistryWrite(this.twThreadId, this.twContext, this.twValue, { status: "success" });
      } else {
        emitRegistryWrite(this.twThreadId, this.twContext, this.twValue, {
          status: "failed", reason: statusReason("RegSetValueExW", status)
        });
      }
    }
  });
}

function installTcpConnect(mainModule) {
  if (Process.platform !== "windows") return;
  let connectAddress;
  try { connectAddress = Process.getModuleByName("ws2_32.dll").getExportByName("connect"); } catch (error) {
    emitDiagnostic("bounded Windows tcp-connect observation unavailable: ws2_32!connect missing"); return;
  }
  const connectModule = moduleSnapshotForAddress(connectAddress, mainModule);
  if (connectModule === null) { emitDiagnostic("bounded Windows tcp-connect observation unavailable: connect module unknown"); return; }
  function endpoint(pointer, length) {
    try {
      const n = length.toUInt32();
      if (n < 16) return null;
      if (pointer.isNull() || pointer.readU16() !== 2) return null;
      const port = ((pointer.add(2).readU8() << 8) | pointer.add(3).readU8()) >>> 0;
      const octets = [4, 5, 6, 7].map(offset => pointer.add(offset).readU8());
      if (port === 0) return null;
      const address = octets.join(".");
      return { address, capture: { requested_length: { status: "known", bytes: utf8ByteLength(address) }, captured_length: utf8ByteLength(address), truncated: false, redaction: { status: "none" }, availability: { status: "captured" } }, port };
    } catch (error) { return null; }
  }
  function emit(threadId, target, result) {
    const event = { protocol_version: 2, message_type: "traceweaver.event", payload: { event_type: "network_activity", sequence: sequence + 1, observed_at: new Date().toISOString(), agent_version: AGENT_VERSION, process_id: Process.id, thread_id: threadId, runtime_address: connectAddress.toString(), module: connectModule, operation: "tcp_connect", target, result } };
    if (sendBoundedEvent(event)) sequence++;
  }
  Interceptor.attach(connectAddress, {
    onEnter(args) { this.twThreadId = Process.getCurrentThreadId(); this.twTarget = endpoint(args[1], args[2]); if (this.twTarget === null) emitDiagnostic("connect endpoint unavailable or unsupported"); },
    onLeave(result) { if (this.twTarget === null) return; let code; try { code = result.toInt32(); } catch (error) { emit(this.twThreadId, this.twTarget, { status: "unavailable", reason: "connect returned an unreadable result" }); return; } emit(this.twThreadId, this.twTarget, code === 0 ? { status: "success" } : { status: "failed", reason: "connect returned " + code }); }
  });
}

function installProcessSpawn(mainModule) {
  if (Process.platform !== "windows") return;
  let address;
  for (const name of ["KernelBase.dll", "kernel32.dll"]) { try { address = Process.getModuleByName(name).getExportByName("CreateProcessW"); break; } catch (error) {} }
  if (address === undefined) { emitDiagnostic("bounded Windows process-spawn observation unavailable: CreateProcessW missing"); return; }
  const module = moduleSnapshotForAddress(address, mainModule); if (module === null) { emitDiagnostic("bounded Windows process-spawn observation unavailable: module unknown"); return; }
  function text(pointer) { if (pointer.isNull()) return null; try { const value = pointer.readUtf16String(1024); if (value === null) return { value: "", requested_length: { status: "unavailable", reason: "process input unreadable" }, captured_length: 0, truncated: false, redaction: { status: "none" }, availability: { status: "unavailable", reason: "process input unreadable" } }; const bytes = utf8ByteLength(value); const truncated = value.length >= 1024; return { value, requested_length: truncated ? { status: "unavailable", reason: "process input exceeds bounded UTF-16 capture" } : { status: "known", bytes }, captured_length: bytes, truncated, redaction: { status: "none" }, availability: { status: "captured" } }; } catch (error) { return { value: "", requested_length: { status: "unavailable", reason: "process input unreadable" }, captured_length: 0, truncated: false, redaction: { status: "none" }, availability: { status: "unavailable", reason: "process input unreadable" } }; } }
  function emit(context, result, pid, tid) { const payload = { event_type: "process_activity", sequence: sequence + 1, observed_at: new Date().toISOString(), agent_version: AGENT_VERSION, process_id: Process.id, thread_id: context.thread, runtime_address: address.toString(), module, operation: "process_spawn", requested_image: context.image, requested_command_line: context.command, requested_working_directory: context.directory, creation_flags: context.flags, result }; if (pid !== undefined) payload.child_process_id = pid; if (tid !== undefined) payload.child_thread_id = tid; if (sendBoundedEvent({ protocol_version: 2, message_type: "traceweaver.event", payload })) sequence++; }
  Interceptor.attach(address, { onEnter(args) { this.tw = { thread: Process.getCurrentThreadId(), image: text(args[0]), command: text(args[1]), flags: args[5].toUInt32(), directory: text(args[7]), information: args[9] }; }, onLeave(result) { let ok; try { ok = !result.isNull(); } catch (error) { emit(this.tw, { status: "unavailable", reason: "CreateProcessW returned an unreadable result" }); return; } if (!ok) { emit(this.tw, { status: "failed", reason: "CreateProcessW returned false" }); return; } try { const pid = this.tw.information.add(Process.pointerSize * 2).readU32(); const tid = this.tw.information.add(Process.pointerSize * 2 + 4).readU32(); if (pid === 0 || tid === 0) { emit(this.tw, { status: "unavailable", reason: "CreateProcessW returned incomplete process information" }); } else { emit(this.tw, { status: "success" }, pid, tid); } } catch (error) { emit(this.tw, { status: "unavailable", reason: "CreateProcessW process information was unreadable" }); } } });
}

if (productMode) {
  rpc.exports = { configureProduct };
} else {
  install();
}
