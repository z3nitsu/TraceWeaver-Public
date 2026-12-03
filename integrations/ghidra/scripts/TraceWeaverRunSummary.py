# TraceWeaver read-only accepted Run capture summary.
#@category TraceWeaver
#@menupath Tools.TraceWeaver.Run Summary

from __future__ import print_function

import hashlib
import importlib
import json
import os
import re
import socket
import stat
import sys


_SUPPORTED_PAYLOAD_SCHEMAS = frozenset((6, 7))
_PAYLOAD_ARTIFACT_TYPE = "traceweaver-linux-user-prefix"
_INSTALL_TYPE = "traceweaver-linux-user-install"
_SCRIPT_RELATIVE = "integrations/ghidra/scripts/TraceWeaverRunSummary.py"
_CLIENT_PREFIX = "integrations/ghidra/traceweaver_client/"
_PAGE_SIZE = 64
_MAX_PAGES = 4
_MAX_METADATA_BYTES = 1024 * 1024
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_CANCEL_CHOICE = "[Cancel]"


class EntryError(Exception):
    pass


def _read_regular_file(path, limit):
    try:
        before = os.lstat(path)
    except OSError:
        raise EntryError("required installed file is missing: " + os.path.basename(path))
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise EntryError("installed file is not regular: " + os.path.basename(path))
    if before.st_uid != os.geteuid() or before.st_mode & 0o022 or before.st_nlink != 1:
        raise EntryError("installed file has unsafe owner, links, or permissions: " + os.path.basename(path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise EntryError("installed file could not be opened safely: " + os.path.basename(path))
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
            or opened.st_nlink != 1
            or opened.st_mode & 0o022
        ):
            raise EntryError("installed file changed during inspection: " + os.path.basename(path))
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(descriptor, min(64 * 1024, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > limit:
            raise EntryError("installed metadata exceeds its size limit")
        return bytes(data)
    finally:
        os.close(descriptor)


def _error_code(error):
    code = getattr(error, "code", None)
    if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
        return code
    return "client_error"


def _parse_checksums(data):
    result = {}
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise EntryError("installed checksum manifest is malformed")
    for line in lines:
        if len(line) < 68 or line[64:66] != "  " or not _HEX_DIGEST.fullmatch(line[:64]):
            raise EntryError("installed checksum manifest is malformed")
        relative = line[66:]
        parts = relative.split("/")
        if (
            not relative
            or relative.startswith("/")
            or "\\" in relative
            or any(part in ("", ".", "..") for part in parts)
            or relative in result
        ):
            raise EntryError("installed checksum manifest contains an unsafe path")
        result[relative] = line[:64]
    return result


def _resolve_script_path():
    try:
        path = str(getSourceFile().getAbsolutePath())
    except Exception:
        raise EntryError("Ghidra did not expose this Script Manager entry's source file")
    if not path or not os.path.isabs(path):
        raise EntryError("Ghidra returned an invalid script source path")
    absolute = os.path.abspath(path)
    if (
        os.path.realpath(absolute) != absolute
        or os.path.basename(absolute) != "TraceWeaverRunSummary.py"
    ):
        raise EntryError("the installed script path is invalid or symbolic")
    return absolute


def _verify_installed_client(script_path):
    script_directory = os.path.dirname(script_path)
    ghidra_directory = os.path.dirname(script_directory)
    prefix_root = os.path.abspath(
        os.path.join(script_directory, os.pardir, os.pardir, os.pardir)
    )
    if os.path.realpath(prefix_root) != prefix_root:
        raise EntryError("the installed prefix path contains a symbolic link")
    package_directory = os.path.join(ghidra_directory, "traceweaver_client")
    try:
        package_stat = os.lstat(package_directory)
    except OSError:
        raise EntryError("installed TraceWeaver client package is missing")
    if (
        stat.S_ISLNK(package_stat.st_mode)
        or not stat.S_ISDIR(package_stat.st_mode)
        or package_stat.st_uid != os.geteuid()
        or package_stat.st_mode & 0o022
        or os.path.realpath(package_directory) != package_directory
    ):
        raise EntryError("installed TraceWeaver client directory is unsafe")

    marker_path = os.path.join(prefix_root, "INSTALL-MANIFEST.json")
    receipt_path = os.path.join(prefix_root, "build-receipt.json")
    sums_path = os.path.join(prefix_root, "SHA256SUMS")
    marker_bytes = _read_regular_file(marker_path, _MAX_METADATA_BYTES)
    receipt_bytes = _read_regular_file(receipt_path, _MAX_METADATA_BYTES)
    sums_bytes = _read_regular_file(sums_path, _MAX_METADATA_BYTES)
    try:
        marker = json.loads(marker_bytes.decode("utf-8"))
        receipt = json.loads(receipt_bytes.decode("utf-8"))
    except Exception:
        raise EntryError("installed prefix metadata is malformed")
    if (
        not isinstance(marker, dict)
        or not isinstance(receipt, dict)
        or set(marker) != {
            "schema_version", "install_type", "build_receipt_sha256", "sha256sums_sha256"
        }
        or set(receipt) != {"schema_version", "artifact_type", "provenance", "build", "source", "files"}
        or type(marker.get("schema_version")) is not int
        or marker.get("schema_version") not in _SUPPORTED_PAYLOAD_SCHEMAS
        or type(receipt.get("schema_version")) is not int
        or receipt.get("schema_version") not in _SUPPORTED_PAYLOAD_SCHEMAS
        or marker.get("schema_version") != receipt.get("schema_version")
        or marker.get("install_type") != _INSTALL_TYPE
        or receipt.get("artifact_type") != _PAYLOAD_ARTIFACT_TYPE
        or hashlib.sha256(receipt_bytes).hexdigest() != marker.get("build_receipt_sha256")
        or hashlib.sha256(sums_bytes).hexdigest() != marker.get("sha256sums_sha256")
    ):
        raise EntryError("installed prefix metadata is missing, outdated, or inconsistent")

    checksums = _parse_checksums(sums_bytes)
    package_paths = {
        path for path in checksums
        if path.startswith(_CLIENT_PREFIX) and path.endswith(".py")
    }
    if _SCRIPT_RELATIVE not in checksums or _CLIENT_PREFIX + "__init__.py" not in package_paths:
        raise EntryError("installed Run Summary entry or client package is absent from its checksum manifest")
    try:
        entries = os.listdir(package_directory)
    except OSError:
        raise EntryError("installed TraceWeaver client package cannot be inspected")
    package_names = set()
    for name in entries:
        path = os.path.join(package_directory, name)
        try:
            metadata = os.lstat(path)
        except OSError:
            raise EntryError("installed TraceWeaver client package changed during inspection")
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or not name.endswith(".py"):
            raise EntryError("installed TraceWeaver client package contains an unexpected entry")
        package_names.add(_CLIENT_PREFIX + name)
    if package_names != package_paths:
        raise EntryError("installed TraceWeaver client package is incomplete or has unexpected files")

    for relative in [_SCRIPT_RELATIVE] + sorted(package_paths):
        path = os.path.join(prefix_root, *relative.split("/"))
        data = _read_regular_file(path, 4 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != checksums[relative]:
            raise EntryError("installed TraceWeaver script or client package was modified")
    return ghidra_directory

def _load_client_api(script_path):
    sibling_root = _verify_installed_client(script_path)
    old_bytecode_policy = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    inserted = sibling_root not in sys.path
    if inserted:
        sys.path.insert(0, sibling_root)
    try:
        api = importlib.import_module("traceweaver_client")
        origin = getattr(api, "__file__", None)
        expected = os.path.join(sibling_root, "traceweaver_client", "__init__.py")
        if not origin or os.path.realpath(os.path.abspath(str(origin))) != expected:
            raise EntryError("Python loaded a TraceWeaver client outside the installed sibling package")
        return api
    except EntryError:
        raise
    except Exception:
        raise EntryError("installed TraceWeaver client package is missing or cannot be imported")
    finally:
        if inserted:
            try:
                sys.path.remove(sibling_root)
            except ValueError:
                pass
        sys.dont_write_bytecode = old_bytecode_policy


def _choice_list(choices):
    try:
        from java.util import ArrayList

        result = ArrayList()
        for choice in choices:
            result.add(choice)
        return result
    except ImportError:
        return choices


def _ask_choice(title, message, choices, default):
    try:
        selected = askChoice(title, message, _choice_list(choices), default)
        if selected is None:
            return None
        selected = str(selected)
        if selected not in choices:
            raise EntryError("Ghidra returned a choice outside the displayed list")
        return selected
    except Exception as error:
        if error.__class__.__name__ in ("CancelledException", "CancellationException"):
            return None
        raise EntryError("Ghidra Run selection dialog failed")


def _current_program_provider(program_manager, selected_program):
    def provide():
        try:
            active = program_manager.getCurrentProgram()
            if active is None or not bool(active == selected_program):
                raise EntryError("the active CodeBrowser Program changed")
            return selected_program
        except EntryError:
            raise
        except Exception:
            raise EntryError("the current CodeBrowser Program could not be checked")

    return provide


def _choose_run(api, client, binary, program_provider):
    continuation = None
    for page_number in range(1, _MAX_PAGES + 1):
        program_provider()
        try:
            page = api.discover_module(
                client,
                binary,
                page_size=_PAGE_SIZE,
                continuation=continuation,
            )
        except Exception as error:
            raise EntryError("protected local Hub discovery failed (" + _error_code(error) + ")")

        choices = []
        by_label = {}
        for candidate in page.runs:
            label = "Run: " + api.format_candidate(candidate)
            if label in by_label:
                raise EntryError("Hub returned indistinguishable Run choices")
            by_label[label] = candidate
            choices.append(label)
        next_label = None
        if page.next_continuation is not None and page_number < _MAX_PAGES:
            next_label = "[Next page]"
            choices.append(next_label)
        choices.append(_CANCEL_CHOICE)

        if not page.runs and page.next_continuation is None:
            println("TraceWeaver: no Runs were found for the exact current Program SHA-256.")
            return None
        if not page.runs and next_label is None:
            println("TraceWeaver: no Runs are on this page; the four-page discovery limit was reached.")
            return None
        if not page.runs and next_label is not None:
            message = "No Runs are on this page. Continue to the next bounded page?"
        else:
            message = (
                "Choose a Run for the current Program SHA-256. "
                "The default is Cancel; no Run is selected automatically."
            )
        if page_number == _MAX_PAGES and page.next_continuation is not None:
            message += " The four-page interaction limit has been reached."
        choice = _ask_choice("TraceWeaver Run Summary", message, choices, _CANCEL_CHOICE)
        if choice is None or choice == _CANCEL_CHOICE:
            println("TraceWeaver: Run selection canceled.")
            return None
        program_provider()
        if next_label is not None and choice == next_label:
            continuation = page.next_continuation
            continue
        candidate = by_label.get(choice)
        if candidate is None:
            raise EntryError("Ghidra returned a Run choice outside the displayed page")
        try:
            return api.select_run(client, page, candidate.node_id, candidate.run_id)
        except Exception as error:
            raise EntryError("the selected Run changed or could not be revalidated (" + _error_code(error) + ")")
    return None


def run():
    try:
        if os.name != "posix" or not hasattr(socket, "SO_PEERCRED"):
            raise EntryError("the protected local analyst transport requires Linux Unix peer credentials")
        if sys.version_info < (3, 10) or getattr(getattr(sys, "implementation", None), "name", None) != "cpython":
            raise EntryError("the installed TraceWeaver client requires CPython 3.10 or later through PyGhidra")
        try:
            headless = bool(isRunningHeadless())
        except Exception:
            raise EntryError("Ghidra did not expose its execution mode")
        if headless:
            raise EntryError("run this entry from the Ghidra CodeBrowser GUI, not headless mode")
        try:
            program = currentProgram
        except Exception:
            raise EntryError("open a current Program in CodeBrowser before running this entry")
        if program is None:
            raise EntryError("open a current Program in CodeBrowser before running this entry")
        try:
            tool = getState().getTool()
            if str(tool.getName()) != "CodeBrowser":
                raise EntryError("run this entry from CodeBrowser")
            from ghidra.app.services import ProgramManager

            program_manager = tool.getService(ProgramManager.class_)
        except EntryError:
            raise
        except Exception:
            raise EntryError("the CodeBrowser ProgramManager service is unavailable")
        if program_manager is None:
            raise EntryError("the CodeBrowser ProgramManager service is unavailable")
        program_provider = _current_program_provider(program_manager, program)
        program_provider()

        script_path = _resolve_script_path()
        api = _load_client_api(script_path)
        try:
            config_file = askFile("Select protected TraceWeaver Hub config (hub.json)", "Open")
        except Exception as error:
            if error.__class__.__name__ in ("CancelledException", "CancellationException"):
                println("TraceWeaver: Hub config selection canceled.")
                return
            raise EntryError("protected Hub config selection failed")
        if config_file is None:
            println("TraceWeaver: Hub config selection canceled.")
            return
        try:
            config_path = str(config_file.getAbsolutePath())
        except Exception:
            raise EntryError("selected Hub config path is unavailable")
        if not config_path or not os.path.isabs(config_path):
            raise EntryError("selected Hub config path is not absolute")
        try:
            client = api.TraceWeaverAnalystClient(config_path=config_path)
        except api.ConfigurationError as error:
            raise EntryError("protected local Hub configuration is unavailable or invalid (" + _error_code(error) + ")")
        except api.UnsupportedPlatformError as error:
            raise EntryError("this runtime cannot use the protected local Hub (" + _error_code(error) + ")")
        except Exception as error:
            raise EntryError("protected local analyst client could not start (" + _error_code(error) + ")")

        try:
            binary = api.identity_from_program(program_provider())
        except Exception as error:
            raise EntryError("the current Program has no usable exact SHA-256 metadata (" + _error_code(error) + ")")
        println("TraceWeaver: discovering Runs for exact Program SHA-256 " + binary.sha256 + ".")
        selection = _choose_run(api, client, binary, program_provider)
        if selection is None:
            return
        program_provider()
        if selection.binary_sha256 != binary.sha256:
            raise EntryError("selected Run SHA-256 differs from the current Program")
        try:
            view = api.query_capture_summary_view(
                client,
                selection,
                program_provider,
                current_selection=selection,
            )
        except Exception as error:
            raise EntryError("protected capture summary is unavailable or stale (" + _error_code(error) + ")")
        class ScriptDisplay(object):
            def println(self, value):
                println(value)

        status = api.GhidraCaptureSummaryViewAdapter(ScriptDisplay()).present(
            view,
            current_selection=selection,
            current_program_provider=program_provider,
        )
        if status != "presented":
            println("TraceWeaver: capture summary was not presented because the Program context changed.")
    except EntryError as error:
        println("TraceWeaver Run Summary failed: " + str(error))
    except Exception as error:
        println("TraceWeaver Run Summary failed (" + _error_code(error) + ").")


run()
