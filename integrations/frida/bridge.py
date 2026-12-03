"""Minimal Frida host bridge: forwards bounded protocol events as JSONL."""

from __future__ import print_function

import argparse
import datetime
import errno
import hashlib
import json
import os
import platform
import queue
import re
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time
import uuid

try:
    import fcntl
except ImportError:  # Generic bridge mode remains available on non-Unix hosts.
    fcntl = None


SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY = "selected-call-input-buffer-v1"
STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY = "string-transformed-metadata-only-v1"
REDACTION_POLICIES = (
    SELECTED_CALL_INPUT_BUFFER_REDACTION_POLICY,
    STRING_TRANSFORMED_METADATA_ONLY_REDACTION_POLICY,
)
MAX_AGENT_SOURCE_BYTES = 1024 * 1024
MAX_PRODUCT_CONFIG_BYTES = 128 * 1024
MAX_PRODUCT_TARGET_BYTES = 256 * 1024 * 1024
MAX_DIRECT_TARGET_BYTES = MAX_PRODUCT_TARGET_BYTES
MAX_CONTROL_MESSAGE_BYTES = 512
MAX_CONTROL_TOTAL_BYTES = 4096
MAX_CONTROL_MESSAGES = 8
MAX_PRODUCT_CONTROL_MESSAGE_BYTES = 64 * 1024
MAX_PRODUCT_CONTROL_TOTAL_BYTES = 64 * 1024
MAX_PRODUCT_CONTROL_MESSAGES = 12
TARGET_CLEANUP_TIMEOUT_SECONDS = 5.0
PIDFD_INFO_EXIT_MASK = 1 << 3
PIDFD_INFO_SIZE = 72
PIDFD_INFO_EXIT_OFFSET = 60
PIDFD_GET_INFO_REQUEST = (3 << 30) | (PIDFD_INFO_SIZE << 16) | (0xff << 8) | 11
PIDFD_INFO_FORMAT = "=QQ11IiII"
MANAGED_FEATURES = (
    "calls.selected",
    "dynamic_resolution",
    "files.write",
    "memory.change",
    "modules.lifecycle",
    "network.connect",
    "permissions.transition",
    "process.spawn",
    "registry.write",
    "strings.transform",
)


def parse_args():
    parser = argparse.ArgumentParser(description="TraceWeaver Frida bridge")
    parser.add_argument("--target", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--managed-features", action="store_true")
    parser.add_argument("--enabled-feature", action="append", default=[])
    parser.add_argument("--direct-cli", action="store_true")
    parser.add_argument("--product", action="store_true")
    parser.add_argument("--product-config-fd", type=int)
    parser.add_argument(
        "--control-fd", type=int,
        help="optional inherited Unix socket for supervised backend lifecycle",
    )
    parser.add_argument(
        "--redaction-policy",
        action="append",
        choices=REDACTION_POLICIES,
        help="apply one bounded, evidence-type-specific redaction policy",
    )
    args = parser.parse_args()
    if args.redaction_policy is not None:
        if len(args.redaction_policy) != 1:
            parser.error("--redaction-policy may be specified only once")
        args.redaction_policy = args.redaction_policy[0]
    if (len(args.enabled_feature) > len(MANAGED_FEATURES)
            or args.enabled_feature != sorted(set(args.enabled_feature))
            or any(feature not in MANAGED_FEATURES for feature in args.enabled_feature)
            or (args.enabled_feature and not args.managed_features)):
        parser.error("managed feature selection is invalid")
    if args.product != (args.product_config_fd is not None):
        parser.error("product mode requires one private configuration socket")
    if args.product and (args.managed_features or args.enabled_feature or args.redaction_policy):
        parser.error("product mode does not accept generic feature or redaction overrides")
    if args.direct_cli and (args.product or args.control_fd is not None or args.managed_features
                            or args.enabled_feature):
        parser.error("direct CLI identity mode cannot be combined with managed supervision")
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        parser.error("--sha256 must be a lowercase SHA-256 digest")
    return args


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def start_instrumentation(device, pid, source, on_message, on_detached,
                         on_cleanup=None, on_stage=None, should_abort=None,
                         product_config=None, on_product_ack=None):
    """Start observation of the process spawned by this bridge, or clean it up."""
    session = None
    try:
        if should_abort is not None and should_abort():
            raise RuntimeError("supervised stop requested")
        if on_stage is not None:
            on_stage("attach")
        session = device.attach(pid)
        session.on("detached", on_detached)
        script = session.create_script(source)
        script.on("message", on_message)
        if should_abort is not None and should_abort():
            raise RuntimeError("supervised stop requested")
        if on_stage is not None:
            on_stage("script_load")
        script.load()
        product_hook_ready = False
        if product_config is not None:
            if should_abort is not None and should_abort():
                raise RuntimeError("supervised stop requested")
            if on_stage is not None:
                on_stage("product_hook")
            sensor_configuration = {
                "profile_name": product_config["profile_name"],
                "profile_version": product_config["profile_version"],
                "profile_schema_version": product_config["profile_schema_version"],
                "profile_definition_sha256": product_config["profile_definition_sha256"],
                "executable_path": product_config["runtime_main_path"],
                "target_sha256": product_config["target_sha256"],
                "export_name": product_config["export_name"],
                "abi": product_config["abi"],
                "elf_type": product_config["elf_type"],
                "module_offset_hex": product_config["module_offset_hex"],
            }
            acknowledgement = script.exports_sync.configure_product(sensor_configuration)
            _validate_product_acknowledgement(acknowledgement, product_config)
            if on_product_ack is not None:
                on_product_ack(acknowledgement)
            product_hook_ready = True
        if should_abort is not None and should_abort():
            raise RuntimeError("supervised stop requested")
        if on_stage is not None:
            on_stage("resume")
        device.resume(pid)
        if product_config is None:
            return session, script
        return session, script, product_hook_ready
    except BaseException:
        # pid belongs to this bridge's spawn; never enumerate or kill unrelated targets.
        try:
            if on_cleanup is not None:
                on_cleanup()
            elif product_config is None:
                device.kill(pid)
            else:
                raise RuntimeError("product target cleanup requires its exact pidfd owner")
        except Exception:
            print("Failed to request cleanup of spawned target after startup failure",
                  file=sys.stderr, flush=True)
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        raise


def _read_product_config(descriptor):
    channel = socket.socket(fileno=descriptor)
    contents = bytearray()
    try:
        while True:
            chunk = channel.recv(8192)
            if not chunk:
                break
            if len(contents) + len(chunk) > MAX_PRODUCT_CONFIG_BYTES:
                raise ValueError("product configuration exceeds its bound")
            contents.extend(chunk)
    finally:
        channel.close()
    value = json.loads(contents.decode("utf-8"))
    expected_keys = {
        "schema_version", "profile_name", "profile_version", "profile_schema_version",
        "profile_definition_sha256", "executable_path", "target_sha256", "object",
        "export_name", "abi", "elf_type", "module_offset_hex", "literal_arguments",
        "duration_seconds", "bridge_sha256", "sensor_sha256",
    }
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise ValueError("invalid product configuration schema")
    if (type(value["schema_version"]) is not int
            or type(value["profile_version"]) is not int
            or type(value["profile_schema_version"]) is not int
            or value["schema_version"] != 1
            or value["profile_name"] != "selected-calls-v1"
            or value["profile_version"] != 1
            or value["profile_schema_version"] != 1
            or not _valid_sha256(value["profile_definition_sha256"])
            or not _valid_sha256(value["target_sha256"])
            or not _valid_sha256(value["bridge_sha256"])
            or not _valid_sha256(value["sensor_sha256"])
            or value["abi"] != "sysv64-u64-u32"
            or value["elf_type"] not in ("et_exec", "et_dyn_pie")
            or not isinstance(value["module_offset_hex"], str)
            or not re.fullmatch(r"[0-9a-f]{1,16}", value["module_offset_hex"])):
        raise ValueError("invalid product profile or selector configuration")
    path = value["executable_path"]
    export_name = value["export_name"]
    if (not isinstance(path, str) or not path.startswith("/") or "\x00" in path
            or len(path.encode("utf-8")) > 4096
            or not isinstance(export_name, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", export_name)):
        raise ValueError("invalid product executable path or export name")
    arguments = value["literal_arguments"]
    if not isinstance(arguments, list) or len(arguments) > 32:
        raise ValueError("invalid product literal argument list")
    framed_bytes = 0
    for argument in arguments:
        if not isinstance(argument, str) or "\x00" in argument:
            raise ValueError("invalid product literal argument")
        encoded = argument.encode("utf-8")
        if len(encoded) > 1024:
            raise ValueError("product argument exceeds its bound")
        framed_bytes += len(encoded) + 1
    if framed_bytes > 8192:
        raise ValueError("product argument vector exceeds its bound")
    if (type(value["duration_seconds"]) is not int
            or not 1 <= value["duration_seconds"] <= 600):
        raise ValueError("invalid product duration")
    identity = value["object"]
    identity_keys = {
        "device", "inode", "size", "mode", "uid", "mtime_seconds",
        "mtime_nanoseconds", "ctime_seconds", "ctime_nanoseconds",
    }
    if not isinstance(identity, dict) or set(identity) != identity_keys:
        raise ValueError("invalid product object identity schema")
    if any(type(number) is not int for number in identity.values()):
        raise ValueError("invalid product object identity values")
    if (identity["size"] <= 0 or identity["size"] > MAX_PRODUCT_TARGET_BYTES
            or identity["mtime_nanoseconds"] < 0
            or identity["mtime_nanoseconds"] >= 1_000_000_000
            or identity["ctime_nanoseconds"] < 0
            or identity["ctime_nanoseconds"] >= 1_000_000_000):
        raise ValueError("invalid product object identity bounds")
    return value


def _valid_sha256(value):
    return (isinstance(value, str) and len(value) == 64
            and all(character in "0123456789abcdef" for character in value))


def _file_identity(metadata):
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mode,
        metadata.st_uid, metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def _expected_file_identity(identity):
    return (
        identity["device"], identity["inode"], identity["size"], identity["mode"],
        identity["uid"],
        identity["mtime_seconds"] * 1_000_000_000 + identity["mtime_nanoseconds"],
        identity["ctime_seconds"] * 1_000_000_000 + identity["ctime_nanoseconds"],
    )


def _directory_identity(metadata):
    return metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid


def _verify_directory(metadata, immediate_parent):
    if not stat.S_ISDIR(metadata.st_mode):
        return False
    if metadata.st_uid not in (0, os.geteuid()):
        return False
    writable_by_others = metadata.st_mode & 0o022
    root_sticky_shared = metadata.st_uid == 0 and metadata.st_mode & stat.S_ISVTX
    return not writable_by_others or (not immediate_parent and root_sticky_shared)


def _verify_prepared_path_before_spawn(product_config):
    """Freshly reopen/hash the target through no-follow directory descriptors."""
    if not sys.platform.startswith("linux"):
        return False
    target_path = product_config["executable_path"]
    components = [component for component in target_path.split("/") if component]
    if (not components or len(components) > 128
            or any(component in (".", "..") for component in components)):
        return False
    directory_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                       | getattr(os, "O_NOFOLLOW", 0)
                       | getattr(os, "O_NONBLOCK", 0)
                       | getattr(os, "O_CLOEXEC", 0))
    file_flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                  | getattr(os, "O_NONBLOCK", 0)
                  | getattr(os, "O_CLOEXEC", 0))
    descriptors = []
    links = []
    file_descriptor = None
    try:
        root = os.open("/", directory_flags)
        descriptors.append(root)
        if not _verify_directory(os.fstat(root), False):
            return False
        parent = root
        for index, name in enumerate(components[:-1]):
            child = os.open(name, directory_flags, dir_fd=parent)
            descriptors.append(child)
            snapshot = os.fstat(child)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            immediate = index == len(components) - 2
            if (not _verify_directory(snapshot, immediate)
                    or _directory_identity(named) != _directory_identity(snapshot)):
                return False
            links.append((parent, name, child, immediate, _directory_identity(snapshot)))
            parent = child

        name = components[-1]
        file_descriptor = os.open(name, file_flags, dir_fd=parent)
        expected = _expected_file_identity(product_config["object"])
        before = os.fstat(file_descriptor)
        if (not stat.S_ISREG(before.st_mode) or _file_identity(before) != expected
                or before.st_uid != os.geteuid() or before.st_mode & 0o500 != 0o500
                or before.st_mode & 0o022 or before.st_mode & 0o6000):
            return False
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(file_descriptor, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_PRODUCT_TARGET_BYTES or total > before.st_size:
                return False
            digest.update(chunk)
        after = os.fstat(file_descriptor)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (total != before.st_size or _file_identity(after) != _file_identity(before)
                or _file_identity(named) != expected
                or digest.hexdigest() != product_config["target_sha256"]):
            return False
        for link_parent, link_name, child, immediate, identity in links:
            current = os.fstat(child)
            named_child = os.stat(link_name, dir_fd=link_parent, follow_symlinks=False)
            if (not _verify_directory(current, immediate)
                    or _directory_identity(current) != identity
                    or _directory_identity(named_child) != identity):
                return False
        return True
    except (OSError, OverflowError, ValueError):
        return False
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _verify_spawned_executable(pid, product_config):
    path = "/proc/{}/exe".format(pid)
    identity = product_config["object"]
    expected = _expected_file_identity(identity)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                         | getattr(os, "O_NONBLOCK", 0))
    digest = hashlib.sha256()
    total = 0
    try:
        before = os.fstat(descriptor)
        named_before = os.stat(path)
        if (not stat.S_ISREG(before.st_mode) or _file_identity(before) != expected
                or _file_identity(named_before) != expected):
            return False
        if (before.st_mode & 0o500 != 0o500 or before.st_mode & 0o022
                or before.st_mode & 0o6000 or before.st_uid != os.geteuid()):
            return False
        while True:
            chunk = os.read(descriptor, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_PRODUCT_TARGET_BYTES or total > identity["size"]:
                return False
            digest.update(chunk)
        after = os.fstat(descriptor)
        current = os.stat(path)
        verified_path = os.readlink(path)
        verified = (
            total == identity["size"]
            and _file_identity(before) == _file_identity(after) == expected
            and _file_identity(current) == expected
            and digest.hexdigest() == product_config["target_sha256"]
            and verified_path.startswith("/")
        )
        if verified:
            product_config["runtime_main_path"] = verified_path
        return verified
    finally:
        os.close(descriptor)


def _validate_product_acknowledgement(acknowledgement, product_config):
    expected_keys = {
        "status", "export_name", "abi", "target_sha256", "module_path",
        "module_base", "module_size", "hook_address",
    }
    if not isinstance(acknowledgement, dict) or set(acknowledgement) != expected_keys:
        raise RuntimeError("selected-call Sensor returned an invalid install acknowledgement")
    string_fields = (
        "status", "export_name", "abi", "target_sha256", "module_path",
        "module_base", "hook_address",
    )
    if any(type(acknowledgement[field]) is not str for field in string_fields):
        raise RuntimeError("selected-call Sensor returned invalid module facts")
    if (not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", acknowledgement["module_base"])
            or not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", acknowledgement["hook_address"])):
        raise RuntimeError("selected-call Sensor returned invalid module addresses")
    try:
        base = int(acknowledgement["module_base"], 16)
        address = int(acknowledgement["hook_address"], 16)
        offset = int(product_config["module_offset_hex"], 16)
        size = acknowledgement["module_size"]
    except (TypeError, ValueError):
        raise RuntimeError("selected-call Sensor returned invalid module facts")
    max_address = (1 << 64) - 1
    if (acknowledgement["status"] != "ready"
            or acknowledgement["export_name"] != product_config["export_name"]
            or acknowledgement["abi"] != product_config["abi"]
            or acknowledgement["target_sha256"] != product_config["target_sha256"]
            or acknowledgement["module_path"] != product_config["runtime_main_path"]
            or type(size) is not int or not 0 < size <= max_address
            or base > max_address or offset > max_address or address > max_address
            or base + size > max_address or base + offset != address
            or not base <= address < base + size):
        raise RuntimeError("selected-call Sensor install facts did not match prepared target")


class SupervisedControl(object):
    """Small, bounded control channel separate from collector stdout/stderr."""

    def __init__(self, descriptor, run_id, product_mode=False):
        self.channel = socket.socket(fileno=descriptor)
        self.channel.setblocking(False)
        self.run_id = run_id
        self.product_mode = product_mode
        self.buffer = bytearray()
        self.bytes_sent = 0
        self.messages_sent = 0
        self.bytes_received = 0
        self.messages_received = 0
        self.stop_requested = False
        self.send_lock = threading.Lock()
        self.epoch_lock = threading.Lock()
        self.binding_pending = None
        self.binding_decision = threading.Event()
        self.binding_accepted = False
        self.epoch_pending = None
        self.epoch_decision = threading.Event()
        self.epoch_accepted = False

    def _message_limit(self):
        return (MAX_PRODUCT_CONTROL_MESSAGE_BYTES if self.product_mode
                else MAX_CONTROL_MESSAGE_BYTES)

    def _total_limit(self):
        return (MAX_PRODUCT_CONTROL_TOTAL_BYTES if self.product_mode
                else MAX_CONTROL_TOTAL_BYTES)

    def send(self, message):
        message = dict(message)
        message["run_id"] = self.run_id
        if self.product_mode:
            message["protocol_version"] = 2
        encoded = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        if (len(encoded) > self._message_limit()
                or self.messages_sent >= (MAX_PRODUCT_CONTROL_MESSAGES if self.product_mode
                                          else MAX_CONTROL_MESSAGES)
                or self.bytes_sent + len(encoded) > self._total_limit()):
            raise ValueError("supervised control output exceeded bound")
        with self.send_lock:
            self.channel.sendall(encoded)
            self.messages_sent += 1
            self.bytes_sent += len(encoded)

    def poll_stop(self):
        if self.stop_requested:
            return False
        while b"\n" not in self.buffer:
            ready, _, _ = select.select([self.channel], [], [], 0)
            if not ready:
                break
            chunk = self.channel.recv(128)
            if not chunk:
                raise EOFError("supervised control channel closed")
            self.bytes_received += len(chunk)
            if self.bytes_received > self._total_limit():
                raise ValueError("supervised control input exceeded bound")
            self.buffer.extend(chunk)
        if b"\n" not in self.buffer:
            if len(self.buffer) > self._message_limit():
                raise ValueError("supervised control message exceeded bound")
            return False
        line, remainder = self.buffer.split(b"\n", 1)
        if len(line) + 1 > self._message_limit():
            raise ValueError("supervised control message exceeded bound")
        if not line or (remainder and not self.product_mode):
            raise ValueError("invalid supervised control framing")
        self.buffer = bytearray(remainder)
        self.messages_received += 1
        message_limit = (MAX_PRODUCT_CONTROL_MESSAGES if self.product_mode
                         else MAX_CONTROL_MESSAGES)
        if self.messages_received > message_limit:
            raise ValueError("supervised control message count exceeded bound")
        request = json.loads(line.decode("utf-8"))
        if not isinstance(request, dict) or self.stop_requested:
            raise ValueError("invalid supervised control request")
        expected_stop_fields = (
            {"type", "run_id", "protocol_version"} if self.product_mode
            else {"type", "run_id"}
        )
        if (set(request) == expected_stop_fields
                and request.get("type") == "stop"
                and request.get("run_id") == self.run_id
                and (not self.product_mode
                     or (type(request.get("protocol_version")) is int
                         and request.get("protocol_version") == 2))):
            self.stop_requested = True
            self.binding_decision.set()
            self.epoch_decision.set()
            return True
        with self.epoch_lock:
            binding = self.binding_pending
            pending = self.epoch_pending
        if (self.product_mode and binding is not None
                and set(request) == {
                    "type", "run_id", "protocol_version", "pid", "binding_token"
                }
                and request.get("type") == "target_bound_accepted"
                and request.get("run_id") == self.run_id
                and type(request.get("protocol_version")) is int
                and request.get("protocol_version") == 2
                and type(request.get("pid")) is int
                and request.get("pid") == binding["pid"]
                and isinstance(request.get("binding_token"), str)
                and request.get("binding_token") == binding["binding_token"]):
            with self.epoch_lock:
                if self.binding_accepted:
                    raise ValueError("duplicate product target binding acceptance")
                self.binding_accepted = True
            self.binding_decision.set()
            return False
        if (self.product_mode and pending is not None
                and set(request) == {
                    "type", "run_id", "protocol_version", "pid", "binding_token",
                    "epoch_token"
                }
                and request.get("type") == "epoch_accepted"
                and isinstance(request.get("run_id"), str)
                and request.get("run_id") == self.run_id
                and type(request.get("protocol_version")) is int
                and request.get("protocol_version") == 2
                and type(request.get("pid")) is int
                and request.get("pid") == pending["pid"]
                and isinstance(request.get("binding_token"), str)
                and request.get("binding_token") == pending["binding_token"]
                and isinstance(request.get("epoch_token"), str)
                and request.get("epoch_token") == pending["epoch_token"]):
            with self.epoch_lock:
                if self.epoch_accepted:
                    raise ValueError("duplicate product epoch acceptance")
                self.epoch_accepted = True
            self.epoch_decision.set()
            return False
        raise ValueError("invalid supervised control request")

    def _await_acceptance(self, decision, accepted_attribute, label):
        while not decision.wait(0.05):
            pass
        if self.stop_requested or not getattr(self, accepted_attribute):
            raise RuntimeError("controller did not accept the product " + label)

    def await_target_binding(self, pid, binding_token, target_identity):
        if (not self.product_mode or self.binding_pending is not None
                or not re.fullmatch(r"[0-9a-f]{32}", binding_token)):
            raise ValueError("unexpected product target binding")
        with self.epoch_lock:
            self.binding_pending = {"pid": pid, "binding_token": binding_token}
        self.send({
            "type": "target_bound",
            "pid": pid,
            "binding_token": binding_token,
            "target_identity": target_identity,
        })
        self._await_acceptance(self.binding_decision, "binding_accepted", "target binding")

    def await_epoch_acceptance(self, pid, binding_token, epoch_token, acknowledgement):
        if (not self.product_mode or not self.binding_accepted
                or self.epoch_pending is not None
                or not re.fullmatch(r"[0-9a-f]{32}", binding_token)
                or not re.fullmatch(r"[0-9a-f]{32}", epoch_token)):
            raise ValueError("unexpected product epoch start")
        with self.epoch_lock:
            self.epoch_pending = {
                "pid": pid,
                "binding_token": binding_token,
                "epoch_token": epoch_token,
            }
        self.send({
            "type": "epoch_started",
            "pid": pid,
            "binding_token": binding_token,
            "epoch_token": epoch_token,
            "sensor_ack": acknowledgement,
        })
        self._await_acceptance(self.epoch_decision, "epoch_accepted", "observation epoch")

    def close(self):
        self.binding_decision.set()
        self.epoch_decision.set()
        try:
            self.channel.close()
        except Exception:
            pass


def _target_is_gone(device, pid, timeout_seconds=0.0):
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            present = any(getattr(process, "pid", None) == pid
                          for process in device.enumerate_processes())
        except Exception:
            return False
        if not present:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))


def _file_change_identity(status):
    return (
        status.st_dev,
        status.st_ino,
        status.st_size,
        getattr(status, "st_mtime_ns", int(status.st_mtime * 1_000_000_000)),
        getattr(status, "st_ctime_ns", int(status.st_ctime * 1_000_000_000)),
    )


def _hash_stable_executable(path, max_bytes=MAX_DIRECT_TARGET_BYTES, abort_requested=None):
    """Hash one bounded executable file handle and reject changes during the read."""
    with open(path, "rb", buffering=0) as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size < 0 or before.st_size > max_bytes:
            raise RuntimeError("spawned executable size or file type is unsupported")
        digest = hashlib.sha256()
        total = 0
        while True:
            if abort_requested is not None and abort_requested():
                raise RuntimeError("direct capture was stopped before identity acceptance")
            chunk = source.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes or total > before.st_size:
                raise RuntimeError("spawned executable changed while hashing")
            digest.update(chunk)
        after = os.fstat(source.fileno())
        if total != before.st_size or _file_change_identity(before) != _file_change_identity(after):
            raise RuntimeError("spawned executable changed while hashing")
        return digest.hexdigest()


def _hash_spawned_executable(pid, proc_root="/proc", abort_requested=None):
    """Return the digest of the actual Linux executable object for a spawned PID."""
    if platform.system() != "Linux":
        raise RuntimeError("direct capture cannot verify spawned executable identity on this platform")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("spawned executable PID is invalid")
    return _hash_stable_executable(
        os.path.join(proc_root, str(pid), "exe"), abort_requested=abort_requested
    )


def _read_direct_control_message(descriptor=0):
    message = bytearray()
    while len(message) < 16:
        chunk = os.read(descriptor, 1)
        if not chunk:
            return bytes(message)
        message.extend(chunk)
        if chunk == b"\n":
            break
    return bytes(message)


def _verify_direct_target_digest(requested_sha256, observed_sha256):
    if (not re.fullmatch(r"[0-9a-f]{64}", requested_sha256)
            or not re.fullmatch(r"[0-9a-f]{64}", observed_sha256)):
        raise RuntimeError("direct target identity is not a canonical SHA-256 digest")
    if observed_sha256 != requested_sha256:
        raise RuntimeError("spawned executable identity differs from requested target")
    return observed_sha256


def _direct_control_action(message):
    if message == b"ACCEPT\n":
        return "accept"
    if message in (b"STOP\n", b""):
        return "stop"
    return "invalid"


def _direct_cli_supported():
    if not (
        platform.system() == "Linux"
        and _pidfd_abi_supported()
        and hasattr(os, "pidfd_open")
        and hasattr(signal, "pidfd_send_signal")
    ):
        return False

    descriptor = None
    try:
        descriptor = os.pidfd_open(os.getpid(), 0)
        if type(descriptor) is not int or descriptor < 0:
            return False
        if _pidfd_fdinfo_pid(descriptor) != os.getpid():
            return False
        signal.pidfd_send_signal(descriptor, 0, None, 0)
        return True
    except (OSError, TypeError, ValueError):
        return False
    finally:
        if type(descriptor) is int and descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _pidfd_abi_supported():
    """Gate the pinned Linux x86_64 pidfd_get_info ABI; ioctl gates the kernel feature."""
    return (
        fcntl is not None
        and sys.platform.startswith("linux")
        and platform.machine().lower() in ("x86_64", "amd64")
        and sys.byteorder == "little"
        and struct.calcsize(PIDFD_INFO_FORMAT) == PIDFD_INFO_SIZE
        and struct.calcsize("=QQ11I") == PIDFD_INFO_EXIT_OFFSET
        and PIDFD_GET_INFO_REQUEST == 0xC048FF0B
    )


def _decode_wait_status(raw_status):
    """Strictly decode Linux wait-style status returned by PIDFD_GET_INFO."""
    if type(raw_status) is not int or not 0 <= raw_status <= 0xffff:
        return None
    if (raw_status & 0x7f) == 0:
        if raw_status & 0x80:
            return None
        return {
            "kind": "exited",
            "exit_code": (raw_status >> 8) & 0xff,
            "signal": None,
            "core_dumped": None,
        }
    signal_number = raw_status & 0x7f
    if (signal_number == 0x7f or signal_number >= signal.NSIG
            or raw_status & 0xff00):
        return None
    return {
        "kind": "signaled",
        "exit_code": None,
        "signal": signal_number,
        "core_dumped": bool(raw_status & 0x80),
    }


def _pidfd_query_once(descriptor):
    if not _pidfd_abi_supported():
        return {"category": "abi_unsupported", "mask": None, "raw_status": None}
    buffer = bytearray(struct.pack(
        PIDFD_INFO_FORMAT, PIDFD_INFO_EXIT_MASK, 0, *([0] * 11), 0, 0, 0
    ))
    try:
        fcntl.ioctl(descriptor, PIDFD_GET_INFO_REQUEST, buffer, True)
    except OSError as error:
        if error.errno in (errno.ENOTTY, errno.ENOSYS, errno.EOPNOTSUPP):
            category = "unsupported"
        elif error.errno == errno.EINVAL:
            category = "invalid_request"
        elif error.errno in (errno.EPERM, errno.EACCES):
            category = "permission"
        else:
            category = "ioctl_error"
        return {"category": category, "mask": None, "raw_status": None}
    if len(buffer) != PIDFD_INFO_SIZE:
        return {"category": "invalid_response", "mask": None, "raw_status": None}
    fields = struct.unpack(PIDFD_INFO_FORMAT, buffer)
    mask, raw_status = fields[0], fields[13]
    if not mask & PIDFD_INFO_EXIT_MASK:
        return {"category": "missing_exit", "mask": mask, "raw_status": raw_status}
    if _decode_wait_status(raw_status) is None:
        return {"category": "invalid_wait_status", "mask": mask, "raw_status": raw_status}
    return {"category": "ok", "mask": mask, "raw_status": raw_status}


def _pidfd_status_proof(descriptor, identity, pollin_observed=True, pollhup_observed=True,
                        provenance="observed_before_cleanup_intent"):
    """Require two returned EXIT-valid queries with identical strict status."""
    first = _pidfd_query_once(descriptor)
    second = _pidfd_query_once(descriptor)
    proof = {
        "state": "unavailable",
        "provenance": provenance,
        "authority": "pidfd_get_info",
        "pidfd_binding": "exact_target",
        "pid": identity["pid"],
        "ppid": identity["ppid"],
        "start_time": identity["start_time"],
        "pollin_observed": bool(pollin_observed),
        "pollhup_observed": bool(pollhup_observed),
        "query_count": 2,
        "queries_stable": False,
        "requested_mask": PIDFD_INFO_EXIT_MASK,
        "query_categories": [first["category"], second["category"]],
        "returned_masks": [first["mask"], second["mask"]],
        "raw_statuses": [first["raw_status"], second["raw_status"]],
        "kind": None,
        "exit_code": None,
        "signal": None,
        "core_dumped": None,
        "unavailable_reason": None,
    }
    proof["queries_stable"] = (
        first["category"] == second["category"]
        and first["mask"] == second["mask"]
        and first["raw_status"] == second["raw_status"]
    )
    if not proof["queries_stable"]:
        proof["unavailable_reason"] = "unstable_status"
        return proof
    if first["category"] != "ok" or second["category"] != "ok":
        proof["unavailable_reason"] = first["category"]
        return proof
    decoded = _decode_wait_status(first["raw_status"])
    if decoded is None:
        proof["unavailable_reason"] = "invalid_wait_status"
        return proof
    proof.update(decoded)
    proof["state"] = "known"
    return proof


def _unavailable_status_proof(identity, reason, pollin_observed=False,
                              pollhup_observed=False,
                              provenance="observed_before_cleanup_intent"):
    return {
        "state": "unavailable",
        "provenance": provenance,
        "authority": "pidfd_get_info",
        "pidfd_binding": "exact_target",
        "pid": identity["pid"],
        "ppid": identity["ppid"],
        "start_time": identity["start_time"],
        "pollin_observed": bool(pollin_observed),
        "pollhup_observed": bool(pollhup_observed),
        "query_count": 0,
        "queries_stable": False,
        "requested_mask": PIDFD_INFO_EXIT_MASK,
        "query_categories": [],
        "returned_masks": [],
        "raw_statuses": [],
        "kind": None,
        "exit_code": None,
        "signal": None,
        "core_dumped": None,
        "unavailable_reason": reason,
    }


def _open_owned_pidfds(pid):
    if (not _pidfd_abi_supported() or not hasattr(os, "pidfd_open")
            or not hasattr(signal, "pidfd_send_signal")):
        raise RuntimeError("exact target pidfd support is unavailable")
    observer = os.pidfd_open(pid, 0)
    cleanup = None
    try:
        cleanup = os.pidfd_open(pid, 0)
        if observer == cleanup:
            raise RuntimeError("observer and cleanup pidfds are not distinct")
        return observer, cleanup
    except BaseException:
        os.close(observer)
        if cleanup is not None:
            os.close(cleanup)
        raise


def _proc_identity(pid):
    path = "/proc/{}/stat".format(pid)
    with open(path, "rb") as source:
        content = source.read(8192)
    close = content.rfind(b")")
    if close < 0:
        raise RuntimeError("target process stat is malformed")
    try:
        reported_pid = int(content[:content.find(b" ")])
        fields = content[close + 1:].split()
        ppid = int(fields[1])
        start_time = int(fields[19])
    except (ValueError, IndexError):
        raise RuntimeError("target process identity is malformed")
    if reported_pid != pid or ppid <= 0 or start_time <= 0:
        raise RuntimeError("target process identity did not bind to the spawned PID")
    return {"pid": pid, "ppid": ppid, "start_time": start_time}


def _pidfd_fdinfo_pid(descriptor):
    with open("/proc/self/fdinfo/{}".format(descriptor), "r", encoding="ascii") as source:
        for line in source:
            if line.startswith("Pid:"):
                value = int(line.split(":", 1)[1].strip())
                return value if value > 0 else None
    return None


def _bind_spawned_target(pid, product_config, observer_fd, cleanup_fd):
    before = _bind_pidfd_to_owned_child(pid, observer_fd, cleanup_fd)
    if not _verify_spawned_executable(pid, product_config):
        raise RuntimeError("spawned executable identity did not match prepared target")
    after = _proc_identity(pid)
    if after != before:
        raise RuntimeError("spawned target process identity changed during verification")
    result = dict(before)
    result["target_sha256"] = product_config["target_sha256"]
    result["runtime_main_path"] = product_config["runtime_main_path"]
    return result


def _bind_pidfd_to_owned_child(pid, observer_fd, cleanup_fd):
    if observer_fd == cleanup_fd:
        raise RuntimeError("observer and cleanup pidfds are not distinct")
    if (_pidfd_fdinfo_pid(observer_fd) != pid
            or _pidfd_fdinfo_pid(cleanup_fd) != pid):
        raise RuntimeError("target pidfds did not bind to the spawned PID")
    before = _proc_identity(pid)
    if before["ppid"] != os.getpid():
        raise RuntimeError("spawned target is not a child of the trusted bridge")
    return before


def _bind_direct_spawned_target(pid, observer_fd, cleanup_fd):
    return _bind_pidfd_to_owned_child(pid, observer_fd, cleanup_fd)


def _wait_pidfd_exit_observation(descriptor, timeout_seconds, initial_observation=None):
    poller = select.poll()
    poller.register(descriptor, select.POLLIN | select.POLLHUP)
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    initial_observation = initial_observation or {}
    pollin_observed = bool(initial_observation.get("pollin_observed", False))
    pollhup_observed = bool(initial_observation.get("pollhup_observed", False))
    if pollin_observed and pollhup_observed:
        return {
            "confirmed": True,
            "pollin_observed": True,
            "pollhup_observed": True,
        }
    first_poll = True
    while first_poll or time.monotonic() < deadline:
        first_poll = False
        remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
        events = poller.poll(remaining_ms)
        if not events:
            break
        for _fd, flags in events:
            if flags & (select.POLLERR | select.POLLNVAL):
                return {
                    "confirmed": False,
                    "pollin_observed": pollin_observed,
                    "pollhup_observed": pollhup_observed,
                    "poll_error": True,
                }
            pollin_observed = pollin_observed or bool(flags & select.POLLIN)
            pollhup_observed = pollhup_observed or bool(flags & select.POLLHUP)
        if pollin_observed and pollhup_observed:
            return {
                "confirmed": True,
                "pollin_observed": True,
                "pollhup_observed": True,
            }
    return {
        "confirmed": False,
        "pollin_observed": pollin_observed,
        "pollhup_observed": pollhup_observed,
        "poll_error": False,
    }


def _observe_pidfd_exit_before_cleanup(descriptor):
    initial = _wait_pidfd_exit_observation(descriptor, 0.0)
    if (initial["confirmed"] or not initial["pollin_observed"]
            or initial.get("poll_error", False)):
        return initial
    return _wait_pidfd_exit_observation(
        descriptor, TARGET_CLEANUP_TIMEOUT_SECONDS, initial
    )


def _wait_pidfd_exit(descriptor, timeout_seconds):
    return _wait_pidfd_exit_observation(descriptor, timeout_seconds)["confirmed"]


def _close_owned_pidfds(observer_fd, cleanup_fd):
    for descriptor in (observer_fd, cleanup_fd):
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _bounded_agent_source(path):
    with open(path, "rb") as agent_file:
        source = agent_file.read(MAX_AGENT_SOURCE_BYTES + 1)
    if len(source) > MAX_AGENT_SOURCE_BYTES:
        raise ValueError("Sensor source exceeds configured asset bound")
    return source.decode("utf-8")


def main():
    args = parse_args()
    control = None
    control_thread = None
    monitor_shutdown = None
    request_target_cleanup = None
    observer_pidfd = None
    cleanup_pidfd = None
    target_identity = None
    binding_token = None
    epoch_token = None
    terminal_status = [None]
    cleanup_intent_recorded = [False]
    cleanup_confirmed = [False]
    cleanup_lock = threading.Lock()
    cleanup_started = [False]
    if args.control_fd is not None:
        if os.name != "posix":
            print("supervised bridge control is supported only on Unix", file=sys.stderr)
            return 2
        try:
            control = SupervisedControl(args.control_fd, args.run_id, args.product)
        except Exception:
            print("unable to initialize supervised bridge control", file=sys.stderr)
            return 2
    pid = None
    device = None
    session = None
    product_config = None
    instrumentation_started = False
    detached = threading.Event()
    detached_reason = ["unknown"]
    detached_crashed = [False]
    startup_stage = ["agent_asset"]
    sensor_runtime_failed = threading.Event()
    try:
        import frida
    except ImportError:
        if control is not None:
            control.send({"type": "failed", "stage": "frida_import"})
        print("TraceWeaver requires the Python 'frida' package: py -m pip install frida", file=sys.stderr)
        if control is not None:
            control.close()
        return 2

    try:
        if args.product:
            startup_stage[0] = "product_config"
            product_config = _read_product_config(args.product_config_fd)
            if args.target != product_config["executable_path"]:
                raise ValueError("target path differs from product configuration")
        if args.direct_cli and not _direct_cli_supported():
            raise RuntimeError(
                "direct CLI requires usable Linux pidfd support to verify and clean up its target"
            )
        source = _bounded_agent_source(args.agent)
        source = source.replace("__TW_REDACTION_POLICY__", json.dumps(args.redaction_policy))
        source = source.replace(
            "__TW_ENABLED_FEATURES__",
            json.dumps(args.enabled_feature if args.managed_features else None),
        )
        source = source.replace("__TW_PRODUCT_MODE__", json.dumps(args.product))

        startup_stage[0] = "device_discovery"
        device = frida.get_local_device()
        target = product_config["executable_path"] if product_config is not None else os.path.abspath(args.target)

        def on_output(process_id, file_descriptor, data):
            if data:
                text = data.decode("utf-8", errors="replace").rstrip()
                if text:
                    print("target: " + text, file=sys.stderr, flush=True)

        device.on("output", on_output)
        startup_stage[0] = "target_spawn"
        runtime_target_sha256 = args.sha256
        if product_config is None:
            pid = device.spawn([target], stdio="pipe")
            if args.direct_cli:
                startup_stage[0] = "target_identity"
                observer_pidfd, cleanup_pidfd = _open_owned_pidfds(pid)
                target_identity = _bind_direct_spawned_target(
                    pid, observer_pidfd, cleanup_pidfd
                )
        else:
            if args.sha256 != product_config["target_sha256"]:
                raise ValueError("target digest differs from product configuration")
            if not _verify_prepared_path_before_spawn(product_config):
                raise RuntimeError("prepared target identity changed before spawn")
            argv = [target] + product_config["literal_arguments"]
            pid = device.spawn(
                target,
                argv=argv,
                envp=["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"],
                cwd=os.path.dirname(target),
                stdio="pipe",
            )
        if product_config is not None:
            startup_stage[0] = "target_identity"
            observer_pidfd, cleanup_pidfd = _open_owned_pidfds(pid)
            target_identity = _bind_spawned_target(
                pid, product_config, observer_pidfd, cleanup_pidfd
            )
            binding_token = uuid.uuid4().hex
        stop_requested = threading.Event()
        monitor_shutdown = threading.Event()
        stop_deadline = [None]

        def request_target_cleanup():
            with cleanup_lock:
                if cleanup_started[0]:
                    return cleanup_confirmed[0]
                if args.direct_cli and (
                    cleanup_pidfd is None or observer_pidfd is None
                    or target_identity is None
                ):
                    # Do not signal a PID until the bridge has proved both
                    # pidfd bindings and the spawned-child relationship.
                    cleanup_started[0] = True
                    stop_requested.set()
                    return False
                preexisting = None
                if ((args.direct_cli or product_config is not None) and observer_pidfd is not None
                        and target_identity is not None):
                    preexisting = _observe_pidfd_exit_before_cleanup(observer_pidfd)
                    if preexisting["confirmed"]:
                        terminal_status[0] = _pidfd_status_proof(
                            observer_pidfd,
                            target_identity,
                            preexisting["pollin_observed"],
                            preexisting["pollhup_observed"],
                            "observed_before_cleanup_intent",
                        )
                # This records cleanup intent only after the immediate exact-
                # pidfd observation has had its chance to prove a prior exit.
                cleanup_started[0] = True
                cleanup_intent_recorded[0] = True
                stop_requested.set()
                if control is not None:
                    control.binding_decision.set()
                    control.epoch_decision.set()
                stop_deadline[0] = time.monotonic() + TARGET_CLEANUP_TIMEOUT_SECONDS
                if product_config is None and not args.direct_cli:
                    try:
                        device.kill(pid)
                    except Exception:
                        pass
                    cleanup_confirmed[0] = _target_is_gone(
                        device, pid, TARGET_CLEANUP_TIMEOUT_SECONDS
                    )
                elif cleanup_pidfd is not None and observer_pidfd is not None:
                    if preexisting is not None and preexisting["confirmed"]:
                        cleanup_confirmed[0] = True
                    else:
                        try:
                            signal.pidfd_send_signal(cleanup_pidfd, signal.SIGKILL, None, 0)
                        except OSError:
                            pass
                        observation = _wait_pidfd_exit_observation(
                            cleanup_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                        )
                        cleanup_confirmed[0] = observation["confirmed"]
                        if target_identity is not None:
                            if observation["confirmed"]:
                                terminal_status[0] = _pidfd_status_proof(
                                    observer_pidfd,
                                    target_identity,
                                    observation["pollin_observed"],
                                    observation["pollhup_observed"],
                                    "observed_after_cleanup_intent",
                                )
                            else:
                                reason = (
                                    "pidfd_missing_pollin"
                                    if not observation["pollin_observed"]
                                    else "pidfd_missing_hup"
                                )
                                terminal_status[0] = _unavailable_status_proof(
                                    target_identity,
                                    reason,
                                    observation["pollin_observed"],
                                    observation["pollhup_observed"],
                                    "observed_after_cleanup_intent",
                                )
                return cleanup_confirmed[0]

        direct_start_decision = None
        direct_stop_requested = threading.Event()
        if args.direct_cli:
            direct_start_decision = queue.Queue(maxsize=1)

            def read_direct_start_decision():
                try:
                    action = _direct_control_action(
                        _read_direct_control_message(sys.stdin.fileno())
                    )
                except Exception:
                    action = "invalid"
                direct_start_decision.put(action)
                if action != "accept":
                    direct_stop_requested.set()

            threading.Thread(
                target=read_direct_start_decision,
                name="traceweaver-direct-start-control",
                daemon=True,
            ).start()
            runtime_target_sha256 = _verify_direct_target_digest(
                args.sha256,
                _hash_spawned_executable(
                    pid, abort_requested=direct_stop_requested.is_set
                ),
            )
            if _proc_identity(pid) != {
                key: target_identity[key] for key in ("pid", "ppid", "start_time")
            }:
                raise RuntimeError("spawned target identity changed during hashing")
            target_identity["target_sha256"] = runtime_target_sha256

        def supervise_control():
            while not monitor_shutdown.wait(0.05):
                if control is None:
                    return
                try:
                    if control.poll_stop():
                        request_target_cleanup()
                        return
                except Exception:
                    # Controller loss is a one-shot request to clean up only
                    # this exact bridge-spawned target.
                    request_target_cleanup()
                    return

        control_thread = None
        if control is not None:
            startup_stage[0] = "control_supervision"
            control_thread = threading.Thread(
                target=supervise_control, name="traceweaver-control", daemon=True
            )
            control_thread.start()
        output_lock = threading.Lock()
        last_sequence = [0]
        session_id = uuid.uuid4().hex
        epoch_token = uuid.uuid4().hex if product_config is not None else None

        source = source.replace(
            "__TW_TARGET_SHA256__", json.dumps(runtime_target_sha256)
        )

        if args.direct_cli:
            assert direct_start_decision is not None
            print(json.dumps({
                "protocol_version": 1,
                "message_type": "traceweaver.direct_target_identity",
                "target_sha256": runtime_target_sha256,
            }, separators=(",", ":")), flush=True)
            try:
                decision = direct_start_decision.get(timeout=10.0)
            except queue.Empty:
                request_target_cleanup()
                raise RuntimeError("direct capture identity acceptance timed out")
            if decision != "accept":
                request_target_cleanup()
                raise RuntimeError("direct capture identity was not accepted by the CLI")

            def supervise_direct_stop():
                try:
                    _read_direct_control_message(sys.stdin.fileno())
                except Exception:
                    pass
                request_target_cleanup()

            # This daemon reads the raw descriptor, not BufferedReader state.
            # The parent keeps stdin open until the bridge exits naturally.
            threading.Thread(
                target=supervise_direct_stop,
                name="traceweaver-direct-stop-control",
                daemon=True,
            ).start()

        if product_config is not None:
            startup_stage[0] = "target_bound"
            control.await_target_binding(pid, binding_token, target_identity)

        def on_detached(reason, crash=None, *_):
            detached_reason[0] = str(reason)
            # Frida's crash payload is intentionally not copied into protocol
            # output; the boolean is sufficient to prevent false success.
            detached_crashed[0] = crash is not None
            detached.set()

        def on_message(message, data):
            if message.get("type") == "send":
                payload = message.get("payload")
                with output_lock:
                    if isinstance(payload, dict):
                        event_payload = payload.get("payload")
                        if isinstance(event_payload, dict):
                            event_sequence = event_payload.get("sequence")
                            if isinstance(event_sequence, int):
                                last_sequence[0] = max(last_sequence[0], event_sequence)
                    print(json.dumps(payload, separators=(",", ":")), flush=True)
            else:
                print("Frida agent error", file=sys.stderr, flush=True)
                sensor_runtime_failed.set()

        def on_stage(stage):
            startup_stage[0] = stage

        def on_product_ack(acknowledgement):
            if (control is None or binding_token is None or epoch_token is None):
                raise RuntimeError("product observation epoch requires trusted supervision")
            control.await_epoch_acceptance(
                pid, binding_token, epoch_token, acknowledgement
            )

        started = start_instrumentation(
            device, pid, source, on_message, on_detached,
            on_cleanup=request_target_cleanup, on_stage=on_stage,
            should_abort=stop_requested.is_set,
            product_config=product_config,
            on_product_ack=on_product_ack if product_config is not None else None,
        )
        if product_config is None:
            session, script = started
            product_hook_ready = False
        else:
            session, script, product_hook_ready = started
        instrumentation_started = True
        if control is not None:
            ready_message = {
                "type": "ready", "pid": pid, "session_id": session_id,
                "target_exit": "unknown",
            }
            if product_config is not None:
                ready_message["target_identity_verified"] = True
                ready_message["product_hook_ready"] = product_hook_ready
                ready_message["binding_token"] = binding_token
                ready_message["epoch_token"] = epoch_token
            control.send(ready_message)
    except BaseException as error:
        if device is not None and pid is not None:
            if request_target_cleanup is not None:
                try:
                    request_target_cleanup()
                except Exception:
                    pass
            elif (args.direct_cli and cleanup_pidfd is not None
                  and observer_pidfd is not None and target_identity is not None):
                try:
                    signal.pidfd_send_signal(cleanup_pidfd, signal.SIGKILL, None, 0)
                except OSError:
                    pass
                cleanup_confirmed[0] = _wait_pidfd_exit(
                    cleanup_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                )
            elif product_config is None:
                if not args.direct_cli:
                    try:
                        device.kill(pid)
                    except Exception:
                        pass
                    _target_is_gone(device, pid, TARGET_CLEANUP_TIMEOUT_SECONDS)
            elif cleanup_pidfd is not None:
                with cleanup_lock:
                    if not cleanup_started[0]:
                        preexisting = None
                        if observer_pidfd is not None:
                            preexisting = _observe_pidfd_exit_before_cleanup(observer_pidfd)
                        cleanup_started[0] = True
                        cleanup_intent_recorded[0] = True
                        if preexisting is not None and preexisting["confirmed"]:
                            cleanup_confirmed[0] = True
                        else:
                            try:
                                signal.pidfd_send_signal(
                                    cleanup_pidfd, signal.SIGKILL, None, 0
                                )
                            except OSError:
                                pass
                            cleanup_confirmed[0] = _wait_pidfd_exit(
                                cleanup_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                            )
            if instrumentation_started and session is not None:
                try:
                    session.detach()
                except Exception:
                    pass
        if pid is None:
            target_gone = True
        elif args.direct_cli and cleanup_started[0]:
            target_gone = cleanup_confirmed[0]
        elif args.direct_cli and cleanup_pidfd is not None and target_identity is not None:
            target_gone = _wait_pidfd_exit(cleanup_pidfd, 0)
        elif args.direct_cli:
            target_gone = False
        elif product_config is None:
            target_gone = device is not None and _target_is_gone(device, pid)
        else:
            target_gone = (
                cleanup_confirmed[0]
                if cleanup_started[0]
                else cleanup_pidfd is not None and _wait_pidfd_exit(cleanup_pidfd, 0)
            )
        if monitor_shutdown is not None:
            monitor_shutdown.set()
        if control_thread is not None and control_thread.ident is not None:
            control_thread.join(timeout=0.25)
        if control is not None:
            try:
                failure_message = {
                    "type": "failed",
                    "stage": startup_stage[0],
                    "pid": pid,
                    "target_exit": "confirmed" if target_gone else "unknown",
                    "cleanup_confirmed": bool(target_gone),
                }
                if product_config is not None and binding_token is not None:
                    failure_message["binding_token"] = binding_token
                    if terminal_status[0] is not None:
                        failure_message["terminal_status"] = terminal_status[0]
                if (product_config is not None and control.epoch_accepted
                        and epoch_token is not None):
                    failure_message["epoch_token"] = epoch_token
                control.send(failure_message)
            except Exception:
                pass
        _close_owned_pidfds(observer_pidfd, cleanup_pidfd)
        if isinstance(error, KeyboardInterrupt):
            return 130
        print("Frida startup failed", file=sys.stderr, flush=True)
        if control is not None:
            control.close()
        if args.direct_cli:
            return 4 if pid is None else 2 if target_gone else 3
        return 2
    try:
        stop_confirmed = False
        while not detached.is_set():
            if sensor_runtime_failed.is_set() and not stop_requested.is_set():
                request_target_cleanup()
            if (stop_requested.is_set() and stop_deadline[0] is not None
                    and time.monotonic() >= stop_deadline[0]):
                detached.wait(0.05)
                break
            detached.wait(0.05)
        if sensor_runtime_failed.is_set() and not stop_requested.is_set():
            request_target_cleanup()
        if monitor_shutdown is not None:
            monitor_shutdown.set()
        if control_thread is not None:
            control_thread.join(timeout=0.25)
        stop_confirmed = cleanup_confirmed[0] if cleanup_started[0] else False
        actually_detached = detached.is_set()
        if actually_detached:
            with output_lock:
                last_sequence[0] += 1
                ended = {
                    "protocol_version": 2,
                    "message_type": "traceweaver.event",
                    "payload": {
                        "event_type": "session_ended",
                        "sequence": last_sequence[0],
                        "observed_at": utc_now(),
                        "agent_version": "bridge-0.1.0",
                        "process_id": pid,
                        "reason": detached_reason[0],
                    },
                }
                print(json.dumps(ended, separators=(",", ":")), flush=True)
        terminal_proof = terminal_status[0]
        if args.direct_cli:
            if (not cleanup_started[0]
                    and detached_reason[0] == "process-terminated"
                    and observer_pidfd is not None):
                exit_observation = _wait_pidfd_exit_observation(
                    observer_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                )
                stop_confirmed = exit_observation["confirmed"]
            else:
                stop_confirmed = cleanup_confirmed[0] if cleanup_started[0] else False
        elif product_config is None:
            if not cleanup_started[0] and detached_reason[0] == "process-terminated":
                stop_confirmed = _target_is_gone(device, pid)
        elif observer_pidfd is not None:
            if terminal_proof is None:
                exit_observation = _wait_pidfd_exit_observation(
                    observer_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                )
                stop_confirmed = exit_observation["confirmed"]
                provenance = (
                    "observed_after_cleanup_intent"
                    if cleanup_intent_recorded[0]
                    else "observed_before_cleanup_intent"
                )
                if stop_confirmed:
                    terminal_proof = _pidfd_status_proof(
                        observer_pidfd,
                        target_identity,
                        exit_observation["pollin_observed"],
                        exit_observation["pollhup_observed"],
                        provenance,
                    )
                else:
                    reason = (
                        "pidfd_missing_pollin" if not exit_observation["pollin_observed"]
                        else "pidfd_missing_hup"
                    )
                    terminal_proof = _unavailable_status_proof(
                        target_identity,
                        reason,
                        exit_observation["pollin_observed"],
                        exit_observation["pollhup_observed"],
                        provenance,
                    )
                terminal_status[0] = terminal_proof
            else:
                stop_confirmed = cleanup_confirmed[0]
        if control is not None and sensor_runtime_failed.is_set():
            failure_message = {
                "type": "failed", "stage": "sensor_runtime", "pid": pid,
                "session_id": session_id,
                "target_exit": "confirmed" if stop_confirmed else "unknown",
                "cleanup_confirmed": stop_confirmed,
            }
            if product_config is not None:
                failure_message["binding_token"] = binding_token
                failure_message["terminal_status"] = terminal_proof
                failure_message["epoch_token"] = epoch_token
            control.send(failure_message)
        elif control is not None:
            finished_message = {
                "type": "finished", "pid": pid, "session_id": session_id,
                "detached": actually_detached,
                "crashed": (
                    terminal_proof is not None
                    and terminal_proof["state"] == "known"
                    and terminal_proof["kind"] == "signaled"
                    and terminal_proof["provenance"] == "observed_before_cleanup_intent"
                    if product_config is not None else bool(detached_crashed[0])
                ),
                "reason": "".join(c for c in detached_reason[0] if c.isalnum() or c in "._-")[:96],
                "target_exit": "confirmed" if stop_confirmed else "unknown",
                "cleanup_confirmed": stop_confirmed,
            }
            if product_config is not None:
                finished_message["binding_token"] = binding_token
                finished_message["epoch_token"] = epoch_token
                finished_message["terminal_status"] = terminal_proof
            control.send(finished_message)
    except KeyboardInterrupt:
        if request_target_cleanup is not None:
            request_target_cleanup()
        elif product_config is None:
            try:
                device.kill(pid)
            except Exception:
                pass
        elif cleanup_pidfd is not None:
            with cleanup_lock:
                if not cleanup_started[0]:
                    preexisting = None
                    if observer_pidfd is not None:
                        preexisting = _observe_pidfd_exit_before_cleanup(observer_pidfd)
                    cleanup_started[0] = True
                    cleanup_intent_recorded[0] = True
                    if preexisting is not None and preexisting["confirmed"]:
                        cleanup_confirmed[0] = True
                    else:
                        try:
                            signal.pidfd_send_signal(cleanup_pidfd, signal.SIGKILL, None, 0)
                        except OSError:
                            pass
        if control is not None:
            try:
                confirmed = (
                    _target_is_gone(device, pid, TARGET_CLEANUP_TIMEOUT_SECONDS)
                    if product_config is None else
                    cleanup_confirmed[0]
                    if cleanup_started[0] else
                    cleanup_pidfd is not None and _wait_pidfd_exit(
                        cleanup_pidfd, TARGET_CLEANUP_TIMEOUT_SECONDS
                    )
                )
                control.send({
                    "type": "failed", "stage": "interrupted", "pid": pid,
                    "session_id": session_id,
                    "target_exit": "confirmed" if confirmed else "unknown",
                    "cleanup_confirmed": confirmed,
                    **({
                        "binding_token": binding_token,
                        "terminal_status": terminal_status[0],
                        **({"epoch_token": epoch_token} if control.epoch_accepted else {}),
                    } if product_config is not None else {}),
                })
            except Exception:
                pass
        return 130
    finally:
        if control is not None:
            control.close()
        _close_owned_pidfds(observer_pidfd, cleanup_pidfd)
    if args.direct_cli and not stop_confirmed:
        return 3
    return 2 if control is None and sensor_runtime_failed.is_set() else 0


if __name__ == "__main__":
    sys.exit(main())
