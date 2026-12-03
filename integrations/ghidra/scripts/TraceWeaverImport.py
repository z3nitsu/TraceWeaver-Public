# TraceWeaver evidence importer.
#@category TraceWeaver
#@menupath Tools.TraceWeaver.Import Evidence

from __future__ import print_function

import json
import errno
import os
import re
import stat
import sys

try:
    from urllib.parse import quote
    from urllib.request import Request, urlopen
except ImportError:
    from urllib import quote
    from urllib2 import Request, urlopen

from ghidra.program.model.listing import CodeUnit


BOOKMARK_TYPE = "Analysis"
BOOKMARK_CATEGORY = "TraceWeaver"
MAX_EXPORT_BYTES = 64 * 1024 * 1024
MAX_MAPPING_EXPORT_BYTES = 64 * 1024 * 1024
_SHA256_MODULE_ID = re.compile(r"^sha256:([0-9a-f]{64})\Z")
_HEX_U64 = re.compile(r"^0x[0-9a-fA-F]{1,16}\Z")


def load_export(bundle_path, max_bytes=MAX_EXPORT_BYTES):
    """Bound actual bytes read, not a racy pre-read file-size estimate."""
    with open(bundle_path, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("export exceeds %d-byte import limit" % max_bytes)
    return json.loads(raw.decode("utf-8"))


def is_headless_script():
    """Use Ghidra's supported execution-mode signal when it is available."""
    try:
        return bool(isRunningHeadless())
    except Exception:
        return False


def select_export_path():
    """Get one post-script path in headless mode, otherwise retain the UI picker."""
    if is_headless_script():
        try:
            arguments = getScriptArgs()
        except Exception as error:
            raise ValueError("could not read headless script arguments: %s" % error)
        if arguments is None or len(arguments) != 1:
            raise ValueError(
                "headless import requires exactly one ghidra-export.json path argument"
            )
        bundle_path = str(arguments[0]).strip()
        if not bundle_path:
            raise ValueError(
                "headless import requires a non-blank ghidra-export.json path argument"
            )
        return bundle_path

    export_file = askFile("Select TraceWeaver ghidra-export.json", "Import")
    return str(export_file.getAbsolutePath())


def normalized_hash(value):
    if value is None:
        return None
    value = str(value).strip().lower()
    return value if len(value) == 64 and all(c in "0123456789abcdef" for c in value) else None


def current_program_hash():
    try:
        return normalized_hash(currentProgram.getExecutableSHA256())
    except Exception:
        return None


def ghidra_application_version():
    """Return Ghidra's application version without relying on Program metadata."""
    try:
        from ghidra.framework import Application
        version = Application.getApplicationVersion()
        version = str(version).strip() if version is not None else ""
        return version or "unknown"
    except Exception:
        return "unknown"


def verify_observation_module(module):
    """Verify only the module carrying this observation; other hashes confer no trust."""
    expected = normalized_hash(module.get("sha256"))
    if module.get("sha256") is not None and expected is None:
        return False, "invalid recorded SHA-256"
    if expected and module.get("module_id") != "sha256:" + expected:
        return False, "recorded module ID does not match its SHA-256"
    actual = current_program_hash()
    if actual and expected:
        if actual == expected:
            return True, "exact_sha256"
        return False, "observation module SHA-256 does not match the open program"
    program_name = str(currentProgram.getName()).lower()
    recorded_name = str(module.get("name", "")).lower()
    if not recorded_name or recorded_name != program_name:
        return False, "no hash match or matching module basename"
    approved = askYesNo(
        "TraceWeaver weak module match",
        "SHA-256 is unavailable for one side. Module basename matches %s. Import this evidence?"
        % recorded_name,
    )
    return approved, "analyst_confirmed_basename" if approved else "weak match declined"


def append_eol_comment(address, text):
    listing = currentProgram.getListing()
    existing = listing.getComment(CodeUnit.EOL_COMMENT, address)
    if existing:
        if text in existing.splitlines():
            return
        text = existing + "\n" + text
    listing.setComment(address, CodeUnit.EOL_COMMENT, text)


def _resolve_module_location(module, location):
    """Return mapped addresses, or None for an inconsistent numeric module proof."""
    rva = int(str(location["rva"]), 16)
    runtime_address = str(location["runtime_address"])
    runtime_va = int(runtime_address, 16)
    base = int(str(module["base_address"]), 16)
    size = int(module["size"])
    if (not 0 <= base <= runtime_va < 2 ** 64
            or not 0 <= rva < size
            or runtime_va - base != rva
            or not module.get("module_id")
            or location.get("module_id") != module["module_id"]):
        return None
    address = currentProgram.getImageBase().add(rva)
    return rva, runtime_address, address


def _stable_function_id(module_id, function, module_size):
    """Identify a function by its module-relative entry RVA, not its load VA."""
    if not isinstance(module_id, str) or not module_id:
        return None
    try:
        module_size = int(str(module_size))
        if module_size <= 0:
            return None
        image_base = currentProgram.getImageBase()
        entry = function.getEntryPoint()
        image_space = image_base.getAddressSpace()
        if image_space is None or entry is None:
            return None
        entry_space = entry.getAddressSpace()
        if entry_space is None or entry_space != image_space:
            return None
        entry_offset = int(str(entry.getOffsetAsBigInteger()))
        base_offset = int(str(image_base.getOffsetAsBigInteger()))
        rva = entry_offset - base_offset
        if not 0 <= rva < module_size or rva >= 2 ** 64:
            return None
        return "function:%s:entry-rva:0x%x" % (module_id, rva)
    except Exception:
        return None


def import_observation(observation, bundle_path):
    context = observation.get("context")
    if context is not None:
        data = observation.get("data")
        if not isinstance(data, dict):
            return False, "invalid call data"
        phase = data.get("phase")
        if phase == "return":
            return False, "call return retained in export; only entry boundaries are annotated"
        if phase != "enter":
            return False, "invalid or missing call phase"
        if not isinstance(context, dict):
            return False, "invalid call context"
        if context.get("runtime_address") != context.get("location", {}).get("runtime_address"):
            return False, "call context and mapped runtime address disagree"
    else:
        context = observation
    module = context.get("module", {})
    verified, match_quality = verify_observation_module(module)
    if not verified:
        return False, "evidence %s: %s" % (observation.get("evidence_id"), match_quality)
    location = context.get("location", {})
    if location.get("status") != "mapped":
        return False, "evidence %s has no normalized static mapping" % observation.get("evidence_id")

    try:
        resolved = _resolve_module_location(module, location)
        if resolved is None:
            return False, "inconsistent module identity or VA/base/RVA mapping"
        rva, runtime_address, address = resolved
    except Exception as error:
        return False, "invalid RVA for evidence %s: %s" % (observation.get("evidence_id"), error)

    if not currentProgram.getMemory().contains(address):
        return False, "RVA 0x%x is outside program memory" % rva

    function = currentProgram.getFunctionManager().getFunctionContaining(address)
    if function is None:
        return False, "RVA 0x%x is not contained in a defined function" % rva
    function_id = _stable_function_id(module.get("module_id"), function, module.get("size"))
    if function_id is None:
        return False, "function entry cannot be normalized to an image-base RVA"

    evidence_id = str(observation.get("evidence_id"))
    if "context" in observation:
        detail = "kind=call_enter | hook=%r | abi=%r | attribution=function_entry" % (
            context.get("hook_name"), context.get("abi"),
        )
    elif "before_hex" in observation:
        detail = (
            "kind=memory_changed | memory_address=%s | captured_length=%s | "
            "before_hex=%s | after_hex=%s"
            % (
                observation.get("memory_address"),
                observation.get("capture", {}).get("captured_length"),
                observation.get("before_hex"),
                observation.get("after_hex"),
            )
        )
    else:
        detail = "kind=%s | transformed_string=%r" % (
            observation.get("kind"),
            observation.get("data", {}).get("transformed_string", ""),
        )
    text = (
        "TraceWeaver evidence %s | runtime=%s | rva=0x%x | %s | bundle=%s | match=%s | run=%s | event=%s"
        % (
            evidence_id,
            runtime_address,
            rva,
            detail,
            bundle_path,
            match_quality,
            observation.get("run_id"),
            observation.get("event_id"),
        )
    )
    currentProgram.getBookmarkManager().setBookmark(
        address, BOOKMARK_TYPE, BOOKMARK_CATEGORY + ":" + evidence_id, text
    )
    append_eol_comment(address, text)
    print(
        "TraceWeaver: mapped %s to %s at %s"
        % (evidence_id, function.getName(), address)
    )
    mapping = {
        "schema_version": 1,
        "mapping_id": "static-mapping:%s:%s" % (observation.get("run_id"), evidence_id),
        "run_id": observation.get("run_id"),
        "evidence_id": evidence_id,
        "mapping_evidence_id": "mapper-evidence:%s:%s" % (observation.get("run_id"), evidence_id),
        "module_id": module.get("module_id"),
        "rva": "0x%x" % rva,
        "function_id": function_id,
        "mapper_backend": "ghidra",
        "mapper_version": ghidra_application_version(),
        "verification_basis": match_quality,
    }
    return True, mapping


def verified_frame_mappings(observation):
    """Return only explicitly captured frames with independently verified mappings."""
    if observation.get("context") is not None:
        data = observation.get("data")
        if not isinstance(data, dict) or data.get("phase") != "enter":
            return []
        stack = data.get("call_stack")
    else:
        stack = observation.get("call_stack")
    if not isinstance(stack, dict):
        return []
    availability = stack.get("availability")
    if isinstance(availability, dict):
        availability = availability.get("status")
    if availability != "captured":
        return []
    frames = stack.get("frames")
    if not isinstance(frames, list):
        return []
    mappings = []
    for frame in frames:
        if not isinstance(frame, dict) or not isinstance(frame.get("position"), int):
            continue
        module = frame.get("module")
        location = frame.get("location")
        if not isinstance(module, dict) or not isinstance(location, dict):
            continue
        verified, match_quality = verify_observation_module(module)
        if not verified or location.get("status") != "mapped":
            continue
        try:
            resolved = _resolve_module_location(module, location)
            if resolved is None:
                continue
            rva, _, address = resolved
        except Exception:
            continue
        if not currentProgram.getMemory().contains(address):
            continue
        function = currentProgram.getFunctionManager().getFunctionContaining(address)
        if function is None:
            continue
        function_id = _stable_function_id(module.get("module_id"), function, module.get("size"))
        if function_id is None:
            continue
        evidence_id = str(observation.get("evidence_id"))
        position = frame["position"]
        mappings.append({
            "schema_version": 1,
            "mapping_id": "static-mapping:%s:%s:frame:%d" % (observation.get("run_id"), evidence_id, position),
            "run_id": observation.get("run_id"),
            "evidence_id": evidence_id,
            "mapping_evidence_id": "mapper-evidence:%s:%s:frame:%d" % (observation.get("run_id"), evidence_id, position),
            "module_id": module.get("module_id"),
            "rva": "0x%x" % rva,
            "frame_position": position,
            "function_id": function_id,
            "mapper_backend": "ghidra",
            "mapper_version": ghidra_application_version(),
            "verification_basis": match_quality,
        })
    return mappings


def mapping_export_path(bundle_path):
    return bundle_path + ".verified-static-mappings.json"


def write_mapping_export(path, mappings):
    """Validate then atomically publish a new owner-private version-1 sidecar.

    Every path component to the immediate parent is opened without following
    symlinks. Linux O_TMPFILE and linkat(AT_EMPTY_PATH) publish an anonymous,
    already-open inode with create-new semantics, refusing existing files,
    symlinks, and hard links. There is no named staging file to substitute or
    unlink.
    Other runtimes fail closed rather than falling back to a name-based write.
    The trusted parent check excludes other UIDs; same-UID processes are not an
    isolation boundary. Legacy basename mappings retain their explicit weak basis.
    """
    payload = {"mapping_export_version": 1, "static_mappings": mappings}
    _validate_mapping_export(payload)
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(encoded) > MAX_MAPPING_EXPORT_BYTES:
        raise ValueError("mapping export exceeds %d-byte limit" % MAX_MAPPING_EXPORT_BYTES)

    absolute_path = os.path.abspath(path)
    parent_path, final_name = os.path.split(absolute_path)
    if not final_name or final_name in (".", ".."):
        raise ValueError("mapping export requires a file name")
    parent_fd = _open_nofollow_directory(parent_path)
    temporary_fd = None
    try:
        parent_metadata = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_metadata.st_mode):
            raise ValueError("mapping export parent is not a directory")
        if parent_metadata.st_uid != os.geteuid():
            raise ValueError("mapping export parent must be owned by the current user")
        if parent_metadata.st_mode & 0o022:
            raise ValueError("mapping export parent must not be group/world writable")

        if not hasattr(os, "O_TMPFILE"):
            raise OSError(errno.ENOTSUP, "anonymous mapping sidecar staging is unavailable")
        flags = os.O_WRONLY | os.O_TMPFILE | getattr(os, "O_CLOEXEC", 0)
        temporary_fd = os.open(".", flags, 0o600, dir_fd=parent_fd)
        os.fchmod(temporary_fd, 0o600)
        temporary_metadata = os.fstat(temporary_fd)
        if (not stat.S_ISREG(temporary_metadata.st_mode) or
                temporary_metadata.st_uid != os.geteuid() or
                stat.S_IMODE(temporary_metadata.st_mode) != 0o600 or
                temporary_metadata.st_nlink != 0):
            raise ValueError("mapping export staging inode is not private and anonymous")
        temporary_identity = (temporary_metadata.st_dev, temporary_metadata.st_ino)
        _write_all(temporary_fd, encoded)
        os.fsync(temporary_fd)

        _assert_parent_directory_unchanged(parent_path, parent_fd)

        try:
            _link_open_file(temporary_fd, parent_fd, final_name)
        except OSError as error:
            if error.errno == errno.EEXIST:
                raise ValueError("mapping export already exists: %s" % path)
            raise
        final_metadata = os.stat(final_name, dir_fd=parent_fd, follow_symlinks=False)
        if (not stat.S_ISREG(final_metadata.st_mode) or
                not _same_file(final_metadata, temporary_identity) or
                final_metadata.st_uid != os.geteuid() or
                stat.S_IMODE(final_metadata.st_mode) != 0o600):
            raise ValueError("mapping export changed during publication")
        # A rename after the pre-publication check means the pinned directory
        # still received a complete file, but the requested pathname changed.
        # Report failure and retain the completed file; never clean via a path
        # that may now name a foreign entry.
        _assert_parent_directory_unchanged(parent_path, parent_fd)
    finally:
        if temporary_fd is not None:
            os.close(temporary_fd)
        os.close(parent_fd)


def _validate_mapping_export(payload):
    if not isinstance(payload, dict) or set(payload) != {"mapping_export_version", "static_mappings"}:
        raise ValueError("mapping export must contain exactly version and static_mappings")
    version = payload["mapping_export_version"]
    if type(version) is not int or version != 1:
        raise ValueError("unsupported mapping export version")
    mappings = payload["static_mappings"]
    if not isinstance(mappings, list):
        raise ValueError("static_mappings must be an array")
    required = {
        "schema_version", "mapping_id", "run_id", "evidence_id",
        "mapping_evidence_id", "module_id", "rva", "function_id",
        "mapper_backend", "mapper_version", "verification_basis",
    }
    for index, mapping in enumerate(mappings):
        if not isinstance(mapping, dict):
            raise ValueError("static_mappings[%d] must be an object" % index)
        fields = set(mapping)
        if fields - required - {"frame_position"} or not required.issubset(fields):
            raise ValueError("static_mappings[%d] has an invalid schema" % index)
        schema_version = mapping["schema_version"]
        if type(schema_version) is not int or schema_version != 1:
            raise ValueError("static_mappings[%d] has an unsupported schema version" % index)
        for field in required - {"schema_version", "rva"}:
            value = mapping[field]
            if not isinstance(value, str) or not value.strip():
                raise ValueError("static_mappings[%d].%s must be a non-empty string" % (index, field))
        if mapping["mapping_evidence_id"] == mapping["evidence_id"]:
            raise ValueError("static_mappings[%d] must retain distinct mapper provenance" % index)
        frame_position = mapping.get("frame_position")
        if frame_position is not None and (type(frame_position) is not int or
                                           not 0 <= frame_position <= 0xffffffff):
            raise ValueError("static_mappings[%d].frame_position is not a u32" % index)
        rva = mapping["rva"]
        if not isinstance(rva, str) or not _HEX_U64.match(rva):
            raise ValueError("static_mappings[%d].rva is not a hexadecimal u64" % index)
        _module_id_is_well_formed(mapping["module_id"], mapping["verification_basis"], index)


def _module_id_is_well_formed(module_id, verification_basis, index):
    if module_id.startswith("sha256:"):
        if not _SHA256_MODULE_ID.match(module_id):
            raise ValueError("static_mappings[%d].module_id has an invalid SHA-256" % index)
        return
    if verification_basis != "analyst_confirmed_basename":
        raise ValueError("static_mappings[%d] lacks an exact SHA-256 module identity" % index)


def _write_all(fd, data):
    offset = 0
    while offset < len(data):
        written = os.write(fd, data[offset:])
        if written <= 0:
            raise IOError("short write while creating mapping export")
        offset += written


def _same_file(metadata, identity):
    return identity is not None and (metadata.st_dev, metadata.st_ino) == identity


def _link_open_file(file_fd, directory_fd, final_name):
    """Atomically hard-link an owned inode by fd; no temporary-name fallback."""
    if not sys.platform.startswith("linux"):
        raise OSError(errno.ENOTSUP, "safe mapping publication requires Linux linkat(AT_EMPTY_PATH)")
    try:
        import ctypes
    except ImportError:
        raise OSError(errno.ENOTSUP, "safe mapping publication is unavailable on this runtime")
    try:
        linkat = ctypes.CDLL(None, use_errno=True).linkat
    except (AttributeError, OSError):
        raise OSError(errno.ENOTSUP, "safe mapping publication requires libc linkat")
    linkat.argtypes = [ctypes.c_int, ctypes.c_char_p,
                       ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    linkat.restype = ctypes.c_int
    destination = os.fsencode(final_name) if hasattr(os, "fsencode") else final_name.encode("utf-8")
    # Linux AT_EMPTY_PATH: olddirfd identifies the open regular file directly.
    if linkat(file_fd, b"", directory_fd, destination, 0x1000) != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number), final_name)


def _open_nofollow_directory(directory_path):
    """Open each path component by dirfd; symlinked parent components fail closed."""
    required_dir_fd = (os.open, os.stat, os.unlink)
    if (not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or
            not hasattr(os, "supports_dir_fd") or
            any(operation not in os.supports_dir_fd for operation in required_dir_fd) or
            not hasattr(os, "fchmod")):
        raise OSError(errno.ENOTSUP, "secure mapping sidecar creation is unavailable on this runtime")
    directory_path = os.path.abspath(directory_path)
    directory_fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in directory_path.split(os.sep):
            if not component:
                continue
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                               dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        return directory_fd
    except Exception:
        os.close(directory_fd)
        raise


def _assert_parent_directory_unchanged(directory_path, directory_fd):
    try:
        current_fd = _open_nofollow_directory(directory_path)
    except OSError as error:
        raise ValueError("mapping export parent directory changed: %s" % error)
    try:
        pinned = os.fstat(directory_fd)
        current = os.fstat(current_fd)
        if (pinned.st_dev, pinned.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("mapping export parent directory changed before publication")
    finally:
        os.close(current_fd)


def import_dynamic_resolution(observation, bundle_path):
    """Annotate resolver and target independently; never turn resolution into invocation."""
    resolver = observation.get("resolver")
    if not isinstance(resolver, dict):
        return 0, [], ["missing resolver"]
    resolver_module = resolver.get("module")
    resolver_location = resolver.get("location")
    if not isinstance(resolver_module, dict) or not isinstance(resolver_location, dict):
        return 0, [], ["invalid resolver module or location"]
    if str(resolver.get("runtime_address")) != str(resolver_location.get("runtime_address")):
        return 0, [], ["resolver runtime address disagrees with location"]
    resolver_view = {
        "evidence_id": observation.get("evidence_id"), "event_id": observation.get("event_id"),
        "run_id": observation.get("run_id"), "kind": "dynamic_resolution_resolver",
        "module": resolver_module, "location": resolver_location,
        "data": {"transformed_string": "resolver=%s requested=%s!%s" % (
            resolver.get("name"), observation.get("requested_module"), observation.get("requested_symbol"))}
    }
    count, mappings, unresolved = 0, [], []
    success, result = import_observation(resolver_view, bundle_path)
    if success:
        count += 1
    else:
        unresolved.append("resolver: %s" % result)
    result = observation.get("result")
    if not isinstance(result, dict):
        return count, mappings, unresolved + ["invalid result"]
    if result.get("status") == "unresolved":
        reason = result.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            unresolved.append("unresolved result lacks reason")
        else:
            unresolved.append("explicitly unresolved: %s" % reason)
        return count, mappings, unresolved
    if result.get("status") != "resolved":
        return count, mappings, unresolved + ["unsupported result status"]
    module, location = result.get("module"), result.get("location")
    if not isinstance(module, dict) or not isinstance(location, dict):
        return count, mappings, unresolved + ["invalid resolved module or location"]
    if str(result.get("runtime_address")) != str(location.get("runtime_address")):
        return count, mappings, unresolved + ["resolved runtime address disagrees with location"]
    target_view = {
        "evidence_id": observation.get("evidence_id"), "event_id": observation.get("event_id"),
        "run_id": observation.get("run_id"), "kind": "dynamic_resolution_target",
        "module": module, "location": location,
        "data": {"transformed_string": "resolved requested=%s!%s" % (
            observation.get("requested_module"), observation.get("requested_symbol"))}
    }
    success, result = import_observation(target_view, bundle_path)
    if success:
        count += 1
        mappings.append(result)
    else:
        unresolved.append("resolved target: %s" % result)
    return count, mappings, unresolved

def import_records(export, bundle_path):
    """Isolate malformed collections and records so neighboring evidence survives."""
    mapped = 0
    mappings = []
    unresolved = []
    for field in ("observations", "memory_observations", "call_observations"):
        records = export.get(field, [])
        if not isinstance(records, list):
            unresolved.append("%s must be a list" % field)
            continue
        for index, observation in enumerate(records):
            try:
                if not isinstance(observation, dict):
                    raise ValueError("observation must be an object")
                if field == "call_observations":
                    if not isinstance(observation.get("context"), dict):
                        unresolved.append(
                            "%s[%d]: call observation requires a dictionary context"
                            % (field, index)
                        )
                        continue
                success, result = import_observation(observation, bundle_path)
                if success:
                    mapped += 1
                    mappings.append(result)
                    mappings.extend(verified_frame_mappings(observation))
                else:
                    unresolved.append("%s[%d]: %s" % (field, index, result))
            except Exception as error:
                # Ghidra API failures are also isolated; report rather than
                # pretending an annotation completed or rolling back analyst work.
                unresolved.append("%s[%d]: import failed: %s" % (field, index, error))
    records = export.get("dynamic_resolutions", [])
    if not isinstance(records, list):
        unresolved.append("dynamic_resolutions must be a list")
    else:
        for index, observation in enumerate(records):
            try:
                if not isinstance(observation, dict):
                    raise ValueError("resolution must be an object")
                imported, resolution_mappings, reasons = import_dynamic_resolution(observation, bundle_path)
                mapped += imported
                mappings.extend(resolution_mappings)
                unresolved.extend("dynamic_resolutions[%d]: %s" % (index, reason) for reason in reasons)
            except Exception as error:
                unresolved.append("dynamic_resolutions[%d]: import failed: %s" % (index, error))
    return mapped, mappings, unresolved



CLIENT_API_VERSION = 1
MAX_HUB_RESPONSE_BYTES = 1024 * 1024
MAX_HUB_URL_BYTES = 2048
MAX_HUB_SSE_BYTES = 128 * 1024
MAX_HUB_SSE_LINE_BYTES = 8 * 1024
MAX_HUB_SSE_DATA_BYTES = 64 * 1024
MAX_HUB_EVENT_ID_BYTES = 128
MAX_HUB_ID_BYTES = 256
HUB_SSE_EVENT_KIND = "traceweaver.run.completed"
HUB_REQUEST_TIMEOUT_SECONDS = 10


def normalized_hub_url(value):
    """Accept only bounded HTTP(S) development API base URLs."""
    value = str(value or "").strip().rstrip("/")
    if (len(value) > MAX_HUB_URL_BYTES
            or not (value.startswith("http://") or value.startswith("https://"))):
        raise ValueError("Hub URL must be a bounded HTTP(S) URL")
    return value


def _hub_storage_locator(value):
    """Validate additive identity metadata and return the API v1 storage route.

    Older Hub API v1 responses expose only node_id/run_id. Newer responses keep
    those aliases and explicitly label them as a storage locator, while the
    manifest identity may legitimately name a different Run ID.
    """
    if not isinstance(value, dict):
        raise ValueError("Hub run identity must be an object")
    node_id = value.get("node_id")
    run_id = value.get("run_id")
    if (not isinstance(node_id, str) or not node_id.strip()
            or not isinstance(run_id, str) or not run_id.strip()
            or len(node_id.encode("utf-8")) > MAX_HUB_ID_BYTES
            or len(run_id.encode("utf-8")) > MAX_HUB_ID_BYTES
            or node_id in (".", "..") or run_id in (".", "..")
            or re.fullmatch(r"[A-Za-z0-9._-]+", node_id) is None
            or re.fullmatch(r"[A-Za-z0-9._-]+", run_id) is None):
        raise ValueError("Hub storage locator is invalid")
    if "storage_locator" in value:
        locator = value["storage_locator"]
        if (not isinstance(locator, dict)
                or locator.get("node_id") != node_id
                or locator.get("run_id") != run_id):
            raise ValueError("Hub storage locator conflicts with API v1 aliases")
    if "manifest_identity" in value:
        manifest = value["manifest_identity"]
        manifest_run = manifest.get("run_id") if isinstance(manifest, dict) else None
        managed_node = manifest.get("managed_node_id") if isinstance(manifest, dict) else None
        if (not isinstance(manifest_run, str) or not manifest_run.strip()
                or len(manifest_run.encode("utf-8")) > MAX_HUB_ID_BYTES
                or (managed_node is not None
                    and (not isinstance(managed_node, str) or not managed_node.strip()
                         or len(managed_node.encode("utf-8")) > MAX_HUB_ID_BYTES))):
            raise ValueError("Hub manifest identity is invalid")
    if "bundle_content_identity" in value:
        content = value["bundle_content_identity"]
        if (not isinstance(content, dict) or content.get("algorithm") != "sha256"
                or normalized_hash(content.get("digest")) is None):
            raise ValueError("Hub bundle content identity is invalid")
    return node_id, run_id


def _hub_identity_matches(reference, response):
    """Require additive identity claims to remain present and equal across API calls."""
    for field in ("storage_locator", "manifest_identity", "bundle_content_identity"):
        if (field in reference) != (field in response):
            raise ValueError("Hub response changed identity fields: " + field)
        if field in reference and response[field] != reference[field]:
            raise ValueError("Hub response identity conflicts: " + field)


def load_hub_json(url, max_bytes=MAX_HUB_RESPONSE_BYTES):
    """Fetch bounded, strict UTF-8 JSON from the untrusted Hub client API."""
    handle = urlopen(url, timeout=10)
    try:
        raw = handle.read(max_bytes + 1)
    finally:
        handle.close()
    if len(raw) > max_bytes:
        raise ValueError("Hub API response exceeds %d-byte limit" % max_bytes)
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Hub API response must be an object")
    return value


def _sse_text(raw):
    """Decode one bounded SSE line across CPython/Jython URL readers."""
    if isinstance(raw, bytes):
        return raw.decode("utf-8")
    return str(raw)


def iter_hub_sse_events(handle, max_bytes=MAX_HUB_SSE_BYTES):
    """Yield bounded JSON SSE events without buffering an unbounded stream."""
    consumed = 0
    event_name = None
    event_id = None
    data_lines = []
    data_bytes = 0

    while True:
        raw_line = handle.readline(MAX_HUB_SSE_LINE_BYTES + 1)
        if not raw_line:
            if event_name is not None or event_id is not None or data_lines:
                raise ValueError("Hub SSE stream ended with an incomplete event")
            return
        consumed += len(raw_line)
        if consumed > max_bytes:
            raise ValueError("Hub SSE stream exceeds %d-byte limit" % max_bytes)
        if len(raw_line) > MAX_HUB_SSE_LINE_BYTES:
            raise ValueError("Hub SSE line exceeds %d-byte limit" % MAX_HUB_SSE_LINE_BYTES)
        line = _sse_text(raw_line).rstrip("\r\n")
        if not line:
            if event_name == HUB_SSE_EVENT_KIND:
                if (not event_id or len(event_id.encode("utf-8")) > MAX_HUB_EVENT_ID_BYTES
                        or not data_lines):
                    raise ValueError("Hub completion event is missing a bounded id or data")
                data = "\n".join(data_lines)
                value = json.loads(data)
                if not isinstance(value, dict):
                    raise ValueError("Hub SSE event data must be an object")
                if value.get("api_version") != CLIENT_API_VERSION:
                    raise ValueError("Hub SSE event uses an unsupported API version")
                if value.get("event_id") != event_id or value.get("kind") != HUB_SSE_EVENT_KIND:
                    raise ValueError("Hub SSE completion event identity is inconsistent")
                yield value
            event_name = None
            event_id = None
            data_lines = []
            data_bytes = 0
            continue
        if line.startswith(":"):
            continue
        field, separator, value = line.partition(":")
        if not separator:
            value = ""
        elif value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_name = value
        elif field == "id":
            event_id = value
        elif field == "data":
            data_lines.append(value)
            data_bytes += len(value.encode("utf-8"))
            if data_bytes > MAX_HUB_SSE_DATA_BYTES:
                raise ValueError("Hub SSE event data exceeds %d-byte limit" % MAX_HUB_SSE_DATA_BYTES)


def hub_completion_events(hub_url, last_event_id=None):
    """Open the opt-in bounded completion stream; callers close the handle."""
    if last_event_id is not None:
        if (not isinstance(last_event_id, str) or not last_event_id.strip()
                or len(last_event_id.strip().encode("utf-8")) > MAX_HUB_EVENT_ID_BYTES):
            raise ValueError("Hub SSE Last-Event-ID must be a bounded non-blank value")
    url = normalized_hub_url(hub_url) + "/api/v1/events"
    request = Request(url) if last_event_id is None else Request(
        url, headers={"Last-Event-ID": str(last_event_id).strip()}
    )
    return urlopen(request, timeout=HUB_REQUEST_TIMEOUT_SECONDS)


def select_hub_run(discovery, binary_sha256, node_id=None, run_id=None):
    """Select one exact binary identity/run pair without guessing ambiguous runs."""
    if (not isinstance(discovery, dict)
            or discovery.get("api_version") != CLIENT_API_VERSION
            or normalized_hash(discovery.get("binary_sha256")) != binary_sha256):
        raise ValueError("invalid or mismatched Hub run-discovery response")
    runs = discovery.get("runs")
    if not isinstance(runs, list):
        raise ValueError("Hub run-discovery response has invalid runs")
    candidates = []
    for value in runs:
        if not isinstance(value, dict):
            raise ValueError("Hub run-discovery response has invalid run")
        candidate_hash = normalized_hash(value.get("target_sha256"))
        candidate_node = value.get("node_id")
        candidate_run = value.get("run_id")
        if (candidate_hash != binary_sha256
                or not isinstance(candidate_node, str) or not candidate_node.strip()
                or not isinstance(candidate_run, str) or not candidate_run.strip()):
            raise ValueError("Hub run-discovery response has invalid identity")
        _hub_storage_locator(value)
        candidates.append(value)
    if (node_id is None) != (run_id is None):
        raise ValueError("Hub Node and run IDs must be supplied together")
    if node_id is not None:
        matches = [value for value in candidates
                   if value["node_id"] == node_id and value["run_id"] == run_id]
        if len(matches) != 1:
            raise ValueError("requested Hub Node/run does not match the current binary")
        return matches[0]
    if len(candidates) != 1:
        raise ValueError("Hub returned %d matching runs; select Node and run explicitly" % len(candidates))
    return candidates[0]


def _hub_event_matches_current_binary(hub_url, event_node, event_run):
    """Use the existing exact-hash run API before accepting an SSE notification."""
    binary_sha256 = current_program_hash()
    if binary_sha256 is None:
        raise ValueError("current program SHA-256 is unavailable")
    discovery = load_hub_json(
        normalized_hub_url(hub_url) + "/api/v1/binaries/" + quote(binary_sha256) + "/runs"
    )
    try:
        select_hub_run(discovery, binary_sha256, event_node, event_run)
    except ValueError:
        return False
    return True


def wait_for_hub_completion(hub_url, node_id=None, run_id=None, last_event_id=None):
    """Wait for a completed current-binary run, then use normal mapping import."""
    if (node_id is None) != (run_id is None):
        raise ValueError("Hub Node and run IDs must be supplied together")
    handle = hub_completion_events(hub_url, last_event_id)
    try:
        for event in iter_hub_sse_events(handle):
            event_node = event.get("node_id")
            event_run = event.get("run_id")
            if (not isinstance(event_node, str) or not event_node.strip()
                    or len(event_node.encode("utf-8")) > MAX_HUB_ID_BYTES
                    or not isinstance(event_run, str) or not event_run.strip()
                    or len(event_run.encode("utf-8")) > MAX_HUB_ID_BYTES):
                raise ValueError("Hub completion event has invalid bounded Node/run identity")
            if node_id is not None and (event_node != node_id or event_run != run_id):
                continue
            if _hub_event_matches_current_binary(hub_url, event_node, event_run):
                return event_node, event_run
    finally:
        handle.close()
    raise ValueError("Hub SSE stream ended before a matching completed run")


def import_hub_mapping(mapping, binary_sha256, hub_reference):
    """Apply one existing Hub mapping after local binary/RVA/function revalidation."""
    if not isinstance(mapping, dict):
        return False, "Hub mapping must be an object"
    if current_program_hash() != binary_sha256:
        return False, "open program SHA-256 does not match selected Hub binary"
    expected_module_id = "sha256:" + binary_sha256
    if mapping.get("module_id") != expected_module_id:
        return False, "Hub mapping module identity does not match selected binary"
    required = ("mapping_id", "evidence_id", "mapping_evidence_id", "function_id",
                "mapper_backend", "mapper_version", "verification_basis")
    if any(not isinstance(mapping.get(field), str) or not mapping[field].strip()
           for field in required):
        return False, "Hub mapping lacks required provenance"
    try:
        rva = int(str(mapping["rva"]), 16)
        if not 0 <= rva < 2 ** 64:
            raise ValueError("RVA out of range")
        address = currentProgram.getImageBase().add(rva)
    except Exception as error:
        return False, "invalid Hub mapping RVA: %s" % error
    if not currentProgram.getMemory().contains(address):
        return False, "Hub mapping RVA 0x%x is outside program memory" % rva
    function = currentProgram.getFunctionManager().getFunctionContaining(address)
    if function is None:
        return False, "Hub mapping RVA 0x%x is not contained in a defined function" % rva
    evidence_id = mapping["evidence_id"]
    detail = (
        "TraceWeaver Hub mapping %s | evidence=%s | rva=0x%x | "
        "hub_function=%s | mapper=%s@%s | verification=%s | hub=%s"
        % (mapping["mapping_id"], evidence_id, rva, mapping["function_id"],
           mapping["mapper_backend"], mapping["mapper_version"],
           mapping["verification_basis"], hub_reference)
    )
    currentProgram.getBookmarkManager().setBookmark(
        address, BOOKMARK_TYPE, BOOKMARK_CATEGORY + ":" + evidence_id, detail
    )
    append_eol_comment(address, detail)
    print("TraceWeaver: applied Hub mapping %s at %s" % (mapping["mapping_id"], address))
    return True, mapping


def import_from_hub(hub_url, node_id=None, run_id=None):
    """Discover one exact current-binary run and import only its verified mappings."""
    binary_sha256 = current_program_hash()
    if binary_sha256 is None:
        raise ValueError("current program SHA-256 is unavailable")
    hub_url = normalized_hub_url(hub_url)
    discovery = load_hub_json(
        hub_url + "/api/v1/binaries/" + quote(binary_sha256) + "/runs"
    )
    selected = select_hub_run(discovery, binary_sha256, node_id, run_id)
    storage_node, storage_run = _hub_storage_locator(selected)
    mappings = load_hub_json(
        hub_url + "/api/v1/runs/" + quote(storage_node) + "/"
        + quote(storage_run) + "/mappings?module_sha256=" + quote(binary_sha256)
    )
    if (mappings.get("api_version") != CLIENT_API_VERSION
            or mappings.get("node_id") != storage_node
            or mappings.get("run_id") != storage_run
            or normalized_hash(mappings.get("module_sha256")) != binary_sha256):
        raise ValueError("invalid or mismatched Hub mapping response")
    if _hub_storage_locator(mappings) != (storage_node, storage_run):
        raise ValueError("Hub mapping storage locator does not match selected run")
    _hub_identity_matches(selected, mappings)
    records = mappings.get("mappings")
    if not isinstance(records, list):
        raise ValueError("Hub mapping response has invalid mappings")
    manifest_identity = selected.get("manifest_identity")
    if isinstance(manifest_identity, dict):
        reference = "%s manifest_run=%s managed_node=%s storage_locator=%s/%s" % (
            hub_url,
            manifest_identity["run_id"],
            manifest_identity.get("managed_node_id") or "not-declared",
            storage_node,
            storage_run,
        )
    else:
        reference = "%s storage_locator_unverified=%s/%s" % (
            hub_url, storage_node, storage_run
        )
    mapped, unresolved = 0, []
    for index, mapping in enumerate(records):
        try:
            success, result = import_hub_mapping(mapping, binary_sha256, reference)
            if success:
                mapped += 1
            else:
                unresolved.append("Hub mappings[%d]: %s" % (index, result))
        except Exception as error:
            unresolved.append("Hub mappings[%d]: import failed: %s" % (index, error))
    return mapped, unresolved


def configured_hub_import():
    """Return optional environment-configured Hub access without changing file import defaults."""
    hub_url = os.environ.get("TRACEWEAVER_HUB_URL")
    if not hub_url:
        return None
    return (
        hub_url,
        os.environ.get("TRACEWEAVER_HUB_NODE_ID"),
        os.environ.get("TRACEWEAVER_HUB_RUN_ID"),
    )


def configured_hub_live_import():
    """Return opt-in live Hub configuration without changing local import defaults."""
    config = configured_hub_import()
    if config is None or os.environ.get("TRACEWEAVER_HUB_LIVE") != "1":
        return None
    return config + (os.environ.get("TRACEWEAVER_HUB_LAST_EVENT_ID"),)


def main():
    live_config = configured_hub_live_import()
    if live_config is not None:
        hub_url, node_id, run_id, last_event_id = live_config
        try:
            completed_node, completed_run = wait_for_hub_completion(
                hub_url, node_id, run_id, last_event_id
            )
            mapped, unresolved = import_from_hub(hub_url, completed_node, completed_run)
        except Exception as error:
            message = "TraceWeaver could not import completed Hub mappings: %s" % error
            print(message)
            if not is_headless_script():
                popup(message)
            return
        for reason in unresolved:
            print("TraceWeaver unresolved: " + reason)
        message = "TraceWeaver Hub live import complete: %d mapped, %d unresolved." % (mapped, len(unresolved))
        print(message)
        if not is_headless_script():
            popup(message)
        return
    hub_config = configured_hub_import()
    if hub_config is not None:
        try:
            mapped, unresolved = import_from_hub(*hub_config)
        except Exception as error:
            message = "TraceWeaver could not import Hub mappings: %s" % error
            print(message)
            if not is_headless_script():
                popup(message)
            return
        for reason in unresolved:
            print("TraceWeaver unresolved: " + reason)
        message = "TraceWeaver Hub import complete: %d mapped, %d unresolved." % (mapped, len(unresolved))
        print(message)
        if not is_headless_script():
            popup(message)
        return
    try:
        bundle_path = select_export_path()
    except Exception as error:
        message = "TraceWeaver could not select export: %s" % error
        print(message)
        if not is_headless_script():
            popup(message)
        return
    try:
        export = load_export(bundle_path)
    except Exception as error:
        message = "TraceWeaver could not read export: %s" % error
        print(message)
        if not is_headless_script():
            popup(message)
        return

    if not isinstance(export, dict):
        message = "TraceWeaver export must be an object"
        print(message)
        if not is_headless_script():
            popup(message)
        return
    if export.get("export_version") != 1:
        message = "TraceWeaver export version is unsupported: %s" % export.get("export_version")
        print(message)
        if not is_headless_script():
            popup(message)
        return
    mapped, mappings, unresolved = import_records(export, bundle_path)
    try:
        output_path = mapping_export_path(bundle_path)
        write_mapping_export(output_path, mappings)
        print("TraceWeaver: wrote %d verified mapping records to %s" % (len(mappings), output_path))
    except Exception as error:
        unresolved.append("mapping export: %s" % error)

    for reason in unresolved:
        print("TraceWeaver unresolved: " + reason)
    message = "TraceWeaver import complete: %d mapped, %d unresolved." % (mapped, len(unresolved))
    print(message)
    if not is_headless_script():
        popup(message)


if __name__ == "__main__":
    main()
