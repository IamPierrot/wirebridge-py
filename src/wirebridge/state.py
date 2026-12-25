"""Protocol-local state for one capture and preference generation."""

from bisect import bisect_right
from dataclasses import replace
from hashlib import sha256
from operator import itemgetter
from threading import Lock, get_ident

from .model import Packet, StateScope
from .validation import MAX_FIELDS, MAX_STRING, validate_text

_MAX_HISTORY = 64 << 20
_Key = tuple[StateScope, int, bytes]


class StateLimitError(RuntimeError):
    """A new commit would exhaust history or exceed the retry limit."""


class _Transaction:
    def __init__(self, capture, packet: Packet, before: int, replay: bool):
        self._capture = capture
        self._owner = get_ident()
        self._frame = packet.number
        self._conversation = packet.conversation_id
        self._before = before
        self._replay = replay
        self._writes: dict[_Key, bytes | None] = {}

    def _check_active(self):
        if self._capture is None or self._owner != get_ident():
            raise RuntimeError("state is local to this callback and thread")

    def _key(self, scope: StateScope, key: str) -> _Key:
        self._check_active()
        if type(scope) is not StateScope:
            raise TypeError("expected a StateScope")
        name = validate_text(key)
        if not name:
            raise ValueError("empty state key")
        index = 0
        if scope is StateScope.FRAME:
            index = self._frame
        elif scope is StateScope.CONVERSATION:
            index = self._conversation
        return scope, index, name

    @property
    def replay(self) -> bool:
        self._check_active()
        return self._replay

    def saved_frame(self, key: str) -> bytes | None:
        k = self._key(StateScope.FRAME, key)
        return self._capture.read(k, self._before + 1) if self._replay else None

    def get(self, scope: StateScope, key: str) -> bytes | None:
        k = self._key(scope, key)
        if k in self._writes:
            return self._writes[k]
        return self._capture.read(k, self._before)

    def _stage(self, key: _Key, value: bytes | None):
        if len(self._writes) == MAX_FIELDS and key not in self._writes:
            raise ValueError("too many distinct state writes")
        self._writes[key] = value

    def set(self, scope: StateScope, key: str, value: bytes) -> None:
        k = self._key(scope, key)
        if type(value) is not bytes:
            raise TypeError("state values must be bytes")
        if len(value) > MAX_STRING:
            raise ValueError("state value too large")
        self._stage(k, value)

    def delete(self, scope: StateScope, key: str) -> None:
        self._stage(self._key(scope, key), None)

    def _close(self):
        self._capture = None
        writes = self._writes
        del self._writes
        return writes


class CaptureState:
    def __init__(self):
        self._lock = Lock()
        self._commits: dict[tuple, int] = {}
        self._history: dict[_Key, list[tuple[int, bytes | None]]] = {}
        self._used = 0

    def read(self, key: _Key, sequence: int) -> bytes | None:
        with self._lock:
            versions = self._history.get(key)
            if not versions:
                return None
            if versions[-1][0] <= sequence:
                return versions[-1][1]
            i = bisect_right(versions, sequence, key=itemgetter(0))
            return versions[i - 1][1] if i else None

    def dissect(self, packet: Packet, decode):
        # Visited, pass-specific metadata and availability of desegmentation
        # do not change which input was originally committed.
        identity = (packet.number, packet.conversation_id, packet.protocol_layer,
                    packet.buffer_offset, packet.reported_length, packet.selector,
                    packet.string_selector, sha256(packet.data).digest())
        for _ in range(64):
            with self._lock:
                seen = self._commits.get(identity)
                before = len(self._commits) if seen is None else seen - 1
            transaction = _Transaction(self, packet, before, seen is not None)
            try:
                reply = decode(replace(packet, state=transaction))
            finally:
                writes = transaction._close()
            _, batch = reply
            if batch is None or seen is not None:
                return reply
            _, _, _, offset, length, _, _ = batch
            if length and not offset:  # No complete TCP prefix.
                return reply
            size = 128 + len(packet.string_selector.encode())
            if self._commit(identity, before, writes, size):
                return reply
        raise StateLimitError("state commit contention limit exceeded")

    def _commit(self, identity, before, writes, size):
        for (_, _, name), value in writes.items():
            size += 128 + len(name) + len(value or b"")
        with self._lock:
            if len(self._commits) != before:
                return False
            if self._used + size > _MAX_HISTORY:
                raise StateLimitError("capture state budget exhausted")
            sequence = before + 1
            previous = self._used
            try:
                for key, value in writes.items():
                    versions = self._history.get(key)
                    if versions is None:
                        self._history[key] = [(sequence, value)]
                    else:
                        versions.append((sequence, value))
                self._commits[identity] = sequence
                self._used += size
            except BaseException:
                # A failed allocation must not leave half a transaction visible.
                self._used = previous
                self._commits.pop(identity, None)
                for key in writes:
                    versions = self._history.get(key)
                    if versions and versions[-1][0] == sequence:
                        versions.pop()
                        if not versions:
                            del self._history[key]
                raise
            return True
