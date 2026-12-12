"""Storage for already checked NER pieces, independent of the detector and its host."""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Callable, Generic, Hashable, Optional, Protocol, TypeVar

Key = TypeVar("Key", bound=Hashable)
LookupKey = TypeVar("LookupKey", bound=Hashable, contravariant=True)
Result = TypeVar("Result")


class ResultCache(Protocol[LookupKey, Result]):
    """The host supplies a partitioned key and a validated, text-free result.

    None means a miss. An empty span collection is a successful result.
    """

    def lookup(self, key: LookupKey, /) -> Optional[Result]: ...

    def store(self, key: LookupKey, result: Result, /) -> None: ...


class MemoryResultCache(Generic[Key, Result]):
    """Bounded process-local LRU with a sliding idle TTL.

    If shared by threads, serialize access with a host lock. Results are
    borrowed by reference. Store immutable results, or copy on the host
    boundary if callers can mutate their copy.
    """

    def __init__(self, *, max_entries: int, idle_seconds: float, clock: Callable[[], float] = time.monotonic):
        if max_entries < 1 or not 0 < idle_seconds < float("inf"):
            raise ValueError("the NER cache requires a positive size and finite idle TTL")
        self._max_entries = max_entries
        self._idle_seconds = idle_seconds
        self._clock = clock
        self._entries: OrderedDict[Key, tuple[float, Result]] = OrderedDict()

    def _prune(self, now: float) -> None:
        while self._entries and (
            len(self._entries) > self._max_entries
            or now - next(iter(self._entries.values()))[0] > self._idle_seconds
        ):
            self._entries.popitem(last=False)

    def lookup(self, key: Key, /, now: Optional[float] = None) -> Optional[Result]:
        if now is None:
            now = self._clock()
        self._prune(now)
        entry = self._entries.get(key)
        if entry is None:
            return None
        self._entries[key] = (now, entry[1])
        self._entries.move_to_end(key)
        return entry[1]

    def store(self, key: Key, result: Result, /, now: Optional[float] = None) -> None:
        if now is None:
            now = self._clock()
        self._entries[key] = (now, result)
        self._entries.move_to_end(key)
        self._prune(now)

    def clear(self) -> None:
        self._entries.clear()

    def count(self, now: Optional[float] = None) -> int:
        self._prune(self._clock() if now is None else now)
        return len(self._entries)
