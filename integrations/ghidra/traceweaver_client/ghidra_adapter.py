"""Duck-typed, import-independent adapter for the Ghidra APIs used here."""

from __future__ import annotations

from functools import wraps
from typing import Any

from .errors import AnalystClientError, NavigationError
from .navigation import (
    MAX_ADDRESS_END_EXCLUSIVE,
    MAX_FUNCTION_RANGES,
    MAX_FUNCTION_WIDTH,
    MAX_MEMORY_BLOCKS,
    MAX_U64,
    FunctionBody,
    ProgramLayout,
    StaticAddressMapping,
    StaticAddressRange,
)
from .program_adapter import identity_from_program


def _guard_host(message: str, code: str):
    """Keep Java/Ghidra failures behind the client's bounded error surface."""

    def decorate(method):
        @wraps(method)
        def wrapped(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except NavigationError:
                raise
            except AnalystClientError as error:
                raise NavigationError(message, code=error.code) from error
            except Exception as error:
                raise NavigationError(message, code=code) from error

        return wrapped

    return decorate


class GhidraProgramAdapter:
    """Read-only Ghidra surface; no Ghidra module is imported by this package."""

    def __init__(self, program: Any) -> None:
        if program is None:
            raise NavigationError("current program is unavailable", code="program_unavailable")
        self.program = program

    @staticmethod
    def _method(target: Any, name: str, *, code: str = "unsupported_address_space") -> Any:
        method = getattr(target, name, None)
        if not callable(method):
            raise NavigationError("required Ghidra method is unavailable", code=code)
        return method

    @staticmethod
    def _offset(address: Any) -> int:
        getter = getattr(address, "getOffsetAsBigInteger", None)
        if not callable(getter):
            raise NavigationError("address does not expose an unsigned offset", code="unsupported_address_space")
        try:
            raw_offset = getter()
            if isinstance(raw_offset, bool) or isinstance(raw_offset, str):
                raise TypeError("address offset is not an integer")
            if isinstance(raw_offset, int):
                offset = raw_offset
            elif "BigInteger" in type(raw_offset).__name__:
                raw_text = str(raw_offset)
                if not raw_text or len(raw_text) > 21:
                    raise ValueError("address offset decimal text exceeds its bound")
                digits = raw_text[1:] if raw_text.startswith("-") else raw_text
                if len(digits) > 20 or not digits or any(character < "0" or character > "9" for character in digits):
                    raise ValueError("address offset is not bounded decimal text")
                offset = int(raw_text, 10)
            else:
                raise TypeError("address offset is not a Ghidra BigInteger")
        except Exception as error:
            raise NavigationError("address offset could not be read", code="invalid_range") from error
        if offset < 0 or offset > MAX_U64:
            raise NavigationError("address offset is outside unsigned 64-bit bounds", code="invalid_range")
        return offset

    @staticmethod
    def _address_space(address: Any) -> Any:
        getter = getattr(address, "getAddressSpace", None)
        if not callable(getter):
            raise NavigationError("address space metadata is unavailable", code="unsupported_address_space")
        try:
            return getter()
        except Exception as error:
            raise NavigationError("address space metadata could not be read", code="unsupported_address_space") from error

    @staticmethod
    def _same_host_object(left: Any, right: Any) -> bool:
        if left is right:
            return True
        try:
            return bool(left == right)
        except Exception:
            return False

    @staticmethod
    def _safe_presentation_name(value: Any) -> str:
        if not isinstance(value, str):
            try:
                value = str(value)
            except Exception:
                return ""
        output = []
        size = 0
        for character in value:
            codepoint = ord(character)
            if 0x20 <= codepoint <= 0x7E and character not in "\\<>\"'":
                escaped = character
            elif codepoint <= 0xFF:
                escaped = "\\x%02x" % codepoint
            elif codepoint <= 0xFFFF:
                escaped = "\\u%04x" % codepoint
            else:
                escaped = "\\U%08x" % codepoint
            if size + len(escaped) > 512:
                break
            output.append(escaped)
            size += len(escaped)
        return "".join(output)

    @staticmethod
    def _iter_host_ranges(source: Any, limit: int, field: str):
        has_next = getattr(source, "hasNext", None)
        next_value = getattr(source, "next", None)
        if callable(has_next) and callable(next_value):
            count = 0
            while True:
                try:
                    if not has_next():
                        return
                    if count >= limit:
                        raise NavigationError("%s exceeds its range limit" % field, code="resource_limit")
                    value = next_value()
                except NavigationError:
                    raise
                except Exception as error:
                    raise NavigationError("%s could not be read" % field, code="function_invalid") from error
                count += 1
                yield value
        else:
            try:
                iterator = iter(source)
            except Exception as error:
                raise NavigationError("%s are not iterable" % field, code="function_invalid") from error
            count = 0
            while True:
                try:
                    value = next(iterator)
                except StopIteration:
                    return
                except Exception as error:
                    raise NavigationError("%s could not be read" % field, code="function_invalid") from error
                if count >= limit:
                    raise NavigationError("%s exceeds its range limit" % field, code="resource_limit")
                count += 1
                yield value

    def _default_space(self) -> Any:
        factory = self._method(self.program, "getAddressFactory")()
        space = self._method(factory, "getDefaultAddressSpace")()
        overlay = self._method(space, "isOverlaySpace")()
        if bool(overlay):
            raise NavigationError("overlay address spaces are unsupported", code="unsupported_address_space")
        unit_size = self._method(space, "getAddressableUnitSize")()
        if isinstance(unit_size, bool) or not isinstance(unit_size, int) or unit_size != 1:
            raise NavigationError("only byte-addressable default spaces are supported", code="unsupported_address_space")
        return space

    @_guard_host("current program layout could not be read", "program_unavailable")
    def capture_layout(self) -> ProgramLayout:
        try:
            instance_id = self._method(self.program, "getUniqueProgramID")()
            if isinstance(instance_id, (bool, float, str)):
                raise ValueError("non-integral instance id")
            instance_id = int(instance_id)
            if not -(1 << 63) <= instance_id < (1 << 63):
                raise ValueError("instance id outside signed host range")
            identity = identity_from_program(self.program)
            image_base = self._method(self.program, "getImageBase")()
            image_base_space = self._address_space(image_base)
            space = self._default_space()
            if not self._same_host_object(image_base_space, space):
                raise NavigationError("image base is outside the default address space", code="unsupported_address_space")
            image_base_va = self._offset(image_base)
            minimum = self._offset(self._method(space, "getMinAddress")())
            maximum = self._offset(self._method(space, "getMaxAddress")())
            space_name = self._method(space, "getName")()
            if not isinstance(space_name, str):
                space_name = str(space_name)
            memory = self._method(self.program, "getMemory")()
            blocks = self._method(memory, "getBlocks")()
        except NavigationError:
            raise
        except AnalystClientError as error:
            raise NavigationError("current program identity is unavailable", code=error.code) from error
        except Exception as error:
            raise NavigationError("current program layout could not be read", code="program_unavailable") from error

        ranges = []
        try:
            iterator = iter(blocks)
        except Exception as error:
            raise NavigationError("program memory blocks are not iterable", code="unsupported_address_space") from error
        for _index in range(MAX_MEMORY_BLOCKS + 1):
            try:
                block = next(iterator)
            except StopIteration:
                break
            if len(ranges) >= MAX_MEMORY_BLOCKS:
                raise NavigationError("program memory block count exceeds its bound", code="resource_limit")
            try:
                start = self._method(block, "getStart")()
                end = self._method(block, "getEnd")()
                if not self._same_host_object(self._address_space(start), space) or not self._same_host_object(
                    self._address_space(end), space
                ):
                    raise NavigationError("memory block uses an unsupported address space", code="unsupported_address_space")
                start_va = self._offset(start)
                end_va = self._offset(end)
                if end_va < start_va:
                    raise NavigationError("memory block range is reversed", code="unsupported_address_space")
                end_exclusive = end_va + 1
                if end_exclusive > MAX_ADDRESS_END_EXCLUSIVE:
                    raise NavigationError("memory block range exceeds unsigned 64-bit bounds", code="invalid_range")
                ranges.append(StaticAddressRange(start_va, end_exclusive))
            except NavigationError:
                raise
            except Exception as error:
                raise NavigationError("program memory block layout is invalid", code="unsupported_address_space") from error
        else:
            raise NavigationError("program memory block count exceeds its bound", code="resource_limit")
        ranges.sort(key=lambda item: (item.start_va, item.end_va_exclusive))
        for previous, current in zip(ranges, ranges[1:]):
            if current.start_va < previous.end_va_exclusive:
                raise NavigationError("program memory blocks overlap in the default space", code="unsupported_address_space")
        try:
            return ProgramLayout(
                instance_id=instance_id,
                object_token=id(self.program),
                sha256=identity.sha256,
                image_base_va=image_base_va,
                address_space_name=space_name,
                address_min_va=minimum,
                address_max_va=maximum,
                memory_ranges=tuple(ranges),
            )
        except NavigationError:
            raise
        except Exception as error:
            raise NavigationError("current program layout is unsupported", code="unsupported_address_space") from error

    def _host_address(self, value: Any, layout: ProgramLayout) -> Any:
        if callable(getattr(value, "getOffsetAsBigInteger", None)):
            try:
                if not self._same_host_object(self._address_space(value), self._default_space()):
                    raise NavigationError("address is not in the default address space", code="unsupported_address_space")
                offset = self._offset(value)
            except NavigationError:
                raise
            except Exception as error:
                raise NavigationError("address could not be inspected", code="invalid_range") from error
            if not layout.address_min_va <= offset <= layout.address_max_va:
                raise NavigationError("address is outside the default address-space bounds", code="invalid_range")
            return value
        if isinstance(value, bool) or not isinstance(value, int):
            raise NavigationError("address must be an unsigned static VA", code="invalid_range")
        offset = value
        if not layout.address_min_va <= offset <= layout.address_max_va:
            raise NavigationError("address is outside the default address-space bounds", code="invalid_range")
        return self.address_for_offset(offset)

    @_guard_host("exact address construction failed", "invalid_range")
    def address_for_offset(self, offset: int) -> Any:
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= MAX_U64:
            raise NavigationError("address offset is outside unsigned 64-bit bounds", code="invalid_range")
        space = self._default_space()
        minimum_address = self._method(space, "getMinAddress")()
        minimum = self._offset(minimum_address)
        delta = offset - minimum
        if delta < 0:
            raise NavigationError("address is below the default address-space minimum", code="invalid_range")
        add_no_wrap = self._method(minimum_address, "addNoWrap")
        try:
            try:
                from java.math import BigInteger  # type: ignore[import-not-found]

                argument = BigInteger(str(delta))
            except ImportError:
                argument = delta
            address = add_no_wrap(argument)
        except Exception as error:
            raise NavigationError("address construction would overflow its space", code="invalid_range") from error
        if self._offset(address) != offset or not self._same_host_object(self._address_space(address), space):
            raise NavigationError("address construction did not preserve the exact offset", code="invalid_range")
        return address

    def _memory_contains(self, address: Any, layout: ProgramLayout, offset: int) -> bool:
        memory = self._method(self.program, "getMemory")()
        if not layout.contains_va(offset):
            return False
        try:
            return bool(self._method(memory, "contains")(address))
        except Exception as error:
            raise NavigationError("program memory containment could not be checked", code="address_unmapped") from error

    def _map_host_address(self, address: Any, layout: ProgramLayout) -> StaticAddressMapping:
        space = self._default_space()
        if not self._same_host_object(self._address_space(address), space):
            raise NavigationError("address is not in the default address space", code="unsupported_address_space")
        offset = self._offset(address)
        if not layout.address_min_va <= offset <= layout.address_max_va:
            raise NavigationError("address is outside the default address-space bounds", code="invalid_range")
        if not self._memory_contains(address, layout, offset):
            raise NavigationError("address is outside loaded program memory", code="address_unmapped")
        if offset < layout.image_base_va:
            raise NavigationError("address precedes the static image base", code="invalid_range")
        rva = offset - layout.image_base_va
        if rva > MAX_U64 or layout.image_base_va + rva != offset:
            raise NavigationError("static RVA arithmetic overflowed", code="invalid_range")
        listing = self._method(self.program, "getListing")()
        try:
            exact_instruction = self._method(listing, "getInstructionAt")(address) is not None
        except Exception as error:
            raise NavigationError("exact instruction status could not be read", code="program_unavailable") from error
        manager = self._method(self.program, "getFunctionManager")()
        try:
            function = self._method(manager, "getFunctionContaining")(address)
        except Exception as error:
            raise NavigationError("containing function status could not be read", code="program_unavailable") from error
        entry_va = None
        if function is not None:
            entry = self._method(function, "getEntryPoint")()
            if not self._same_host_object(self._address_space(entry), space):
                raise NavigationError("containing function uses an unsupported address space", code="function_invalid")
            entry_va = self._offset(entry)
            if not layout.contains_va(entry_va):
                raise NavigationError("containing function entry is outside loaded memory", code="function_invalid")
            get_name = getattr(function, "getName", None)
            if callable(get_name):
                try:
                    presentation_name = self._safe_presentation_name(get_name())
                except Exception:
                    presentation_name = ""
            else:
                presentation_name = ""
        else:
            presentation_name = ""
        return StaticAddressMapping(
            program=layout,
            virtual_address=offset,
            rva=rva,
            exact_instruction=exact_instruction,
            containing_function_entry_va=entry_va,
            containing_function_name=presentation_name or None,
        )

    @_guard_host("static address mapping failed", "program_unavailable")
    def map_address(self, address: Any) -> StaticAddressMapping:
        layout = self.capture_layout()
        host_address = self._host_address(address, layout)
        return self._map_host_address(host_address, layout)

    @_guard_host("RVA mapping failed", "invalid_range")
    def map_rva(self, rva: int) -> StaticAddressMapping:
        layout = self.capture_layout()
        if isinstance(rva, bool) or not isinstance(rva, int) or not 0 <= rva <= MAX_U64:
            raise NavigationError("evidence RVA is outside unsigned 64-bit bounds", code="invalid_range")
        if layout.image_base_va > MAX_U64 - rva:
            raise NavigationError("image-base plus evidence RVA overflows unsigned 64-bit", code="invalid_range")
        address_offset = layout.image_base_va + rva
        if address_offset > layout.address_max_va:
            raise NavigationError("evidence RVA exceeds the current address space", code="address_unmapped")
        address = self.address_for_offset(address_offset)
        return self._map_host_address(address, layout)

    def _function_program_matches(self, function: Any) -> bool:
        getter = getattr(function, "getProgram", None)
        if not callable(getter):
            raise NavigationError("function program identity is unavailable", code="function_invalid")
        try:
            function_program = getter()
        except Exception as error:
            raise NavigationError("function program identity could not be read", code="function_invalid") from error
        return self._same_host_object(function_program, self.program)

    def _body_ranges(self, function: Any, layout: ProgramLayout) -> Tuple[StaticAddressRange, ...]:
        body = self._method(function, "getBody", code="function_invalid")()
        ranges_source = self._method(body, "getAddressRanges", code="function_invalid")(True)
        output = []
        aggregate_width = 0
        for address_range in self._iter_host_ranges(ranges_source, MAX_FUNCTION_RANGES, "function body ranges"):
            start = self._method(address_range, "getMinAddress", code="function_invalid")()
            end = self._method(address_range, "getMaxAddress", code="function_invalid")()
            space = self._default_space()
            if not self._same_host_object(self._address_space(start), space) or not self._same_host_object(
                self._address_space(end), space
            ):
                raise NavigationError("function body uses an unsupported address space", code="function_invalid")
            start_va = self._offset(start)
            end_va = self._offset(end)
            if end_va < start_va or end_va == MAX_U64:
                raise NavigationError("function range end cannot be represented safely", code="invalid_range")
            end_exclusive = end_va + 1
            if not _interval_is_mapped(layout, start_va, end_exclusive):
                raise NavigationError("function body range crosses unmapped memory", code="address_unmapped")
            if start_va < layout.image_base_va:
                raise NavigationError("function body precedes the static image base", code="invalid_range")
            start_rva = start_va - layout.image_base_va
            end_rva = end_exclusive - layout.image_base_va
            if start_rva > MAX_U64 or end_rva > MAX_U64:
                raise NavigationError("function body RVA range overflows", code="invalid_range")
            mapped = StaticAddressRange(start_va, end_exclusive, start_rva, end_rva)
            if output and mapped.start_va < output[-1].end_va_exclusive:
                raise NavigationError("function body ranges overlap or are unsorted", code="function_invalid")
            aggregate_width += mapped.width
            if aggregate_width > MAX_FUNCTION_WIDTH:
                raise NavigationError("function body exceeds its aggregate width limit", code="resource_limit")
            output.append(mapped)
        if not output:
            raise NavigationError("defined function body has no address ranges", code="function_invalid")
        return tuple(output)

    @_guard_host("function body could not be read", "function_invalid")
    def function_body(self, function: Any) -> FunctionBody:
        layout = self.capture_layout()
        if not self._function_program_matches(function):
            raise NavigationError("function belongs to a different program instance", code="identity_mismatch")
        entry = self._method(function, "getEntryPoint", code="function_invalid")()
        if not self._same_host_object(self._address_space(entry), self._default_space()):
            raise NavigationError("function entry uses an unsupported address space", code="function_invalid")
        entry_va = self._offset(entry)
        if not layout.contains_va(entry_va) or entry_va < layout.image_base_va:
            raise NavigationError("function entry is outside mapped static memory", code="function_invalid")
        manager = self._method(self.program, "getFunctionManager")()
        current = self._method(manager, "getFunctionAt", code="function_invalid")(entry)
        if current is None or not self._same_host_object(current, function):
            raise NavigationError("function is not the exact current-program function", code="function_invalid")
        ranges = self._body_ranges(current, layout)
        return FunctionBody(
            entry_va=entry_va,
            entry_rva=entry_va - layout.image_base_va,
            ranges=ranges,
        )

    @_guard_host("function entry could not be read", "function_invalid")
    def function_body_at(self, entry_va: int) -> FunctionBody:
        layout = self.capture_layout()
        address = self.address_for_offset(entry_va)
        manager = self._method(self.program, "getFunctionManager")()
        function = self._method(manager, "getFunctionAt", code="function_invalid")(address)
        if function is None:
            raise NavigationError("function entry no longer exists", code="function_invalid")
        return self.function_body(function)


def _interval_is_mapped(layout: ProgramLayout, start: int, end_exclusive: int) -> bool:
    cursor = start
    for region in layout.memory_ranges:
        if region.end_va_exclusive <= cursor:
            continue
        if region.start_va > cursor:
            return False
        cursor = max(cursor, region.end_va_exclusive)
        if cursor >= end_exclusive:
            return True
    return False
