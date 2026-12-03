"""Duck-typed Ghidra persistence APIs for explicitly owned annotations."""

from __future__ import annotations

from typing import Any, Iterator, Optional, Tuple

from .errors import AnnotationBudgetExceeded, AnnotationError

MAX_BOOKMARK_COMMENT_BYTES = 4 * 1024
MAX_BOOKMARK_TYPE_CHARS = 64
MAX_BOOKMARK_CATEGORY_CHARS = 512


class GhidraAnnotationAdapter:
    """Small adapter for BookmarkManager, StringPropertyMap and transactions.

    No Ghidra packages are imported at module import time. Only exact bookmark
    operations and one dedicated string-property map are exposed.
    """

    def __init__(self, program: Any) -> None:
        if program is None:
            raise AnnotationError("current program is unavailable", code="annotation_stale")
        self.program = program

    @staticmethod
    def _method(target: Any, name: str) -> Any:
        try:
            method = getattr(target, name, None)
        except Exception as error:
            raise AnnotationError("required Ghidra API is unavailable", code="annotation_host") from error
        if not callable(method):
            raise AnnotationError("required Ghidra API is unavailable", code="annotation_host")
        return method

    def _call(self, target: Any, name: str, *args: Any) -> Any:
        try:
            return self._method(target, name)(*args)
        except AnnotationError:
            raise
        except Exception as error:
            raise AnnotationError("Ghidra annotation API call failed", code="annotation_host") from error

    def property_manager(self) -> Any:
        return self._call(self.program, "getUsrPropertyManager")

    def get_ledger_map(self, name: str) -> Any:
        manager = self.property_manager()
        return self._call(manager, "getStringPropertyMap", name)

    def create_ledger_map(self, name: str) -> Any:
        manager = self.property_manager()
        try:
            result = self._call(manager, "createStringPropertyMap", name)
        except AnnotationError as error:
            raise AnnotationError("owned annotation ledger map could not be created", code="annotation_host") from error
        if result is None:
            raise AnnotationError("owned annotation ledger map was not created", code="annotation_host")
        return result

    def ledger_get(self, property_map: Any, address: Any) -> Optional[str]:
        value = self._call(property_map, "get", address)
        if value is None:
            return None
        try:
            text = value if isinstance(value, str) else str(value)
            if len(text) > 16 * 1024:
                raise AnnotationBudgetExceeded("owned annotation ledger value exceeds its bound", code="annotation_limit")
            encoded = text.encode("utf-8", "strict")
        except AnnotationBudgetExceeded:
            raise
        except Exception as error:
            raise AnnotationError("owned annotation ledger value is invalid", code="annotation_conflict") from error
        if len(encoded) > 16 * 1024:
            raise AnnotationBudgetExceeded("owned annotation ledger value exceeds its bound", code="annotation_limit")
        return text

    def ledger_add(self, property_map: Any, address: Any, value: str) -> None:
        try:
            size = len(value.encode("utf-8", "strict"))
        except Exception as error:
            raise AnnotationError("owned annotation ledger value is invalid", code="annotation_host") from error
        if size > 16 * 1024:
            raise AnnotationBudgetExceeded("owned annotation ledger value exceeds its bound", code="annotation_limit")
        self._call(property_map, "add", address, value)

    def ledger_remove(self, property_map: Any, address: Any) -> None:
        removed = self._call(property_map, "remove", address)
        if removed is False:
            raise AnnotationError("owned annotation ledger entry changed before removal", code="annotation_stale")

    @staticmethod
    def _iter_host(iterator: Any) -> Iterator[Any]:
        has_next = getattr(iterator, "hasNext", None)
        next_method = getattr(iterator, "next", None)
        if callable(has_next) and callable(next_method):
            while True:
                try:
                    if not has_next():
                        return
                    yield next_method()
                except Exception as error:
                    raise AnnotationError("Ghidra property iterator failed", code="annotation_host") from error
        try:
            source = iter(iterator)
        except Exception as error:
            raise AnnotationError("Ghidra property iterator is invalid", code="annotation_host") from error
        while True:
            try:
                yield next(source)
            except StopIteration:
                return
            except Exception as error:
                raise AnnotationError("Ghidra property iterator failed", code="annotation_host") from error

    def ledger_addresses(self, property_map: Any, *, limit: int) -> Tuple[Any, ...]:
        iterator = self._call(property_map, "getPropertyIterator")
        output = []
        for address in self._iter_host(iterator):
            if len(output) >= limit:
                raise AnnotationBudgetExceeded("owned annotation ledger scan exceeds its bound", code="annotation_limit")
            output.append(address)
        return tuple(output)

    def bookmark_manager(self) -> Any:
        return self._call(self.program, "getBookmarkManager")

    def bookmarks(self, bookmark_type: str, *, limit: int) -> Tuple[Any, ...]:
        iterator = self._call(self.bookmark_manager(), "getBookmarksIterator", bookmark_type)
        output = []
        for bookmark in self._iter_host(iterator):
            if len(output) >= limit:
                raise AnnotationBudgetExceeded("bookmark ownership scan exceeds its bound", code="annotation_limit")
            output.append(bookmark)
        return tuple(output)

    def get_bookmark(self, address: Any, bookmark_type: str, category: str) -> Any:
        return self._call(self.bookmark_manager(), "getBookmark", address, bookmark_type, category)

    def bookmark_fields(self, bookmark: Any) -> Tuple[str, str, str]:
        if bookmark is None:
            raise AnnotationError("bookmark is missing", code="annotation_conflict")
        bookmark_type = self._call(bookmark, "getTypeString")
        category = self._call(bookmark, "getCategory")
        comment = self._call(bookmark, "getComment")
        if not all(isinstance(value, str) for value in (bookmark_type, category, comment)):
            raise AnnotationError("bookmark fields are invalid", code="annotation_conflict")
        if len(bookmark_type) > MAX_BOOKMARK_TYPE_CHARS or len(category) > MAX_BOOKMARK_CATEGORY_CHARS:
            raise AnnotationBudgetExceeded("bookmark identity field exceeds its bound", code="annotation_limit")
        if len(comment) > MAX_BOOKMARK_COMMENT_BYTES:
            raise AnnotationError("bookmark comment conflicts with the generated payload", code="annotation_conflict")
        try:
            if len(comment.encode("utf-8", "strict")) > MAX_BOOKMARK_COMMENT_BYTES:
                raise AnnotationError("bookmark comment conflicts with the generated payload", code="annotation_conflict")
        except UnicodeEncodeError as error:
            raise AnnotationError("bookmark comment is not valid UTF-8", code="annotation_conflict") from error
        return bookmark_type, category, comment

    def bookmark_type_category(self, bookmark: Any) -> Tuple[str, str]:
        if bookmark is None:
            raise AnnotationError("bookmark is missing", code="annotation_conflict")
        bookmark_type = self._call(bookmark, "getTypeString")
        category = self._call(bookmark, "getCategory")
        if not isinstance(bookmark_type, str) or not isinstance(category, str):
            raise AnnotationError("bookmark identity fields are invalid", code="annotation_conflict")
        if len(bookmark_type) > MAX_BOOKMARK_TYPE_CHARS or len(category) > MAX_BOOKMARK_CATEGORY_CHARS:
            raise AnnotationBudgetExceeded("bookmark identity field exceeds its bound", code="annotation_limit")
        return bookmark_type, category

    def bookmark_address(self, bookmark: Any) -> Any:
        return self._call(bookmark, "getAddress")

    def set_bookmark(self, address: Any, bookmark_type: str, category: str, text: str) -> Any:
        return self._call(self.bookmark_manager(), "setBookmark", address, bookmark_type, category, text)

    def remove_bookmark(self, bookmark: Any) -> None:
        self._call(self.bookmark_manager(), "removeBookmark", bookmark)

    def current_transaction_info(self) -> Any:
        return self._call(self.program, "getCurrentTransactionInfo")

    def ensure_idle_unlocked(self) -> None:
        if self.current_transaction_info() is not None:
            raise AnnotationError("an existing Ghidra transaction is open", code="annotation_transaction")
        locked = self._call(self.program, "isLocked")
        if locked is not False:
            raise AnnotationError("program is locked by another operation", code="annotation_transaction")

    def start_transaction(self, description: str) -> Tuple[int, int]:
        self.ensure_idle_unlocked()
        raw_id = self._call(self.program, "startTransaction", description)
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            raise AnnotationError("Ghidra transaction ID is invalid", code="annotation_transaction")
        try:
            info = self.current_transaction_info()
            if info is None:
                raise AnnotationError("Ghidra transaction did not open", code="annotation_transaction")
            aggregate_id = self._transaction_info_id(info)
            self.ensure_transaction(description, aggregate_id)
            return raw_id, aggregate_id
        except Exception:
            # No writes have happened yet. Close only the subtransaction returned
            # by our own startTransaction call; never roll back an aggregate which
            # may contain another participant.
            try:
                self.end_transaction(raw_id, True)
            except Exception as cleanup_error:
                raise AnnotationError("annotation transaction could not close its own startup scope", code="annotation_transaction") from cleanup_error
            raise

    @staticmethod
    def _transaction_info_id(info: Any) -> int:
        try:
            value = GhidraAnnotationAdapter._method(info, "getID")()
        except AnnotationError:
            raise
        except Exception as error:
            raise AnnotationError("Ghidra transaction metadata is unavailable", code="annotation_transaction") from error
        if isinstance(value, bool) or not isinstance(value, int):
            raise AnnotationError("Ghidra transaction metadata is invalid", code="annotation_transaction")
        return value

    def ensure_transaction(self, description: str, aggregate_id: int) -> None:
        info = self.current_transaction_info()
        if info is None or self._transaction_info_id(info) != aggregate_id:
            raise AnnotationError("Ghidra transaction ownership changed", code="annotation_transaction")
        get_open = self._method(info, "getOpenSubTransactions")
        try:
            open_transactions = get_open()
        except Exception as error:
            raise AnnotationError("Ghidra transaction ownership is unavailable", code="annotation_transaction") from error
        if isinstance(open_transactions, str):
            values = (open_transactions,)
        else:
            size = getattr(open_transactions, "size", None)
            get = getattr(open_transactions, "get", None)
            if callable(size) and callable(get):
                try:
                    count = size()
                    if isinstance(count, bool) or not isinstance(count, int) or count > 2:
                        raise AnnotationError("Ghidra transaction ownership is not exclusive", code="annotation_transaction")
                    values = tuple(get(index) for index in range(count))
                except AnnotationError:
                    raise
                except Exception as error:
                    raise AnnotationError("Ghidra transaction ownership is invalid", code="annotation_transaction") from error
            else:
                try:
                    iterator = iter(open_transactions)
                    first = next(iterator, None)
                    second = next(iterator, None)
                    values = () if first is None else ((first,) if second is None else (first, second))
                except Exception as error:
                    raise AnnotationError("Ghidra transaction ownership is invalid", code="annotation_transaction") from error
        if values != (description,):
            raise AnnotationError("Ghidra transaction is not exclusively owned", code="annotation_transaction")

    def end_transaction(self, transaction_id: int, commit: bool) -> bool:
        result = self._call(self.program, "endTransaction", transaction_id, commit)
        if not isinstance(result, bool):
            raise AnnotationError("Ghidra transaction result is invalid", code="annotation_transaction")
        return result

    def rollback_transaction(self, transaction_id: int) -> None:
        try:
            self._call(self.program, "endTransaction", transaction_id, False)
        except AnnotationError:
            raise
        if self.current_transaction_info() is not None:
            raise AnnotationError("Ghidra rollback did not close its transaction", code="annotation_transaction")
