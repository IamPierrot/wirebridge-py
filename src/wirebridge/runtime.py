"""Dispatch frozen protocol slots against capture-local generations."""

from collections import OrderedDict
from dataclasses import replace
from sys import getsizeof
from threading import Lock
from types import MappingProxyType

from .model import CachePolicy, Packet, ProtocolSpec
from .state import CaptureState, StateLimitError
from .validation import validate_packet, validate_preference, validate_result

OK, REJECT, INVALID, CALLBACK, FAILURE = range(5)
_Reply = tuple[int, tuple | None]


def _size(value) -> int:
    # Only bounded tuples of immutable primitives reach the cache.
    return getsizeof(value) + (sum(map(_size, value)) if type(value) is tuple else 0)


class _Cache:
    def __init__(self, policy: CachePolicy):
        self._policy = policy
        self._lock = Lock()
        self._entries: OrderedDict[tuple, tuple[_Reply, int]] = OrderedDict()
        self._used = 0

    def dissect(self, p: Packet, decode) -> _Reply:
        if not p.number or p.buffer_offset < 0 or not p.data or len(p.data) > self._policy.max_bytes:
            return decode(p)
        key = (p.number, p.src, p.dst, p.has_ports, p.src_port, p.dst_port, p.layers,
               p.reported_length, p.visited, p.selector, p.string_selector, p.buffer_offset,
               p.can_desegment, p.conversation_id, p.protocol_layer, p.data)
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None:
                self._entries.move_to_end(key)
                return hit[0]

        reply = decode(p)
        if reply[0] not in (OK, REJECT):
            return reply
        size = _size(key) + _size(reply)
        if size > self._policy.max_bytes:
            return reply
        # Compare full bytes, not just a fingerprint; detach the source buffer
        # only on insertion. Packed results are already immutable snapshots.
        stored = (*key[:-1], memoryview(p.data).tobytes())
        with self._lock:
            if stored in self._entries:  # A concurrent miss filled this entry.
                self._entries.move_to_end(stored)
                return reply
            while (len(self._entries) >= self._policy.max_entries or
                   self._used + size > self._policy.max_bytes):
                _, (_, evicted) = self._entries.popitem(last=False)
                self._used -= evicted
            self._entries[stored] = reply, size
            self._used += size
        return reply


class _Generation:
    def __init__(self, spec: ProtocolSpec, slots: dict[int, int], preferences: MappingProxyType):
        self.spec = spec
        self.slots = slots
        self.preferences = preferences
        self.state = CaptureState() if spec.stateful else None
        self.cache = _Cache(spec.cache) if spec.cache.enabled and not spec.stateful else None

    def _decode(self, packet: Packet) -> _Reply:
        try:
            result = self.spec.dissect(packet)
        except BaseException:
            return CALLBACK, None
        batch = validate_result(self.spec, packet, result, self.slots)
        return (OK, batch) if batch is not None else (REJECT, None)

    def dispatch(self, heuristic: int, packet: Packet) -> _Reply:
        if type(heuristic) is not int or not -1 <= heuristic < len(self.spec.heuristics):
            return INVALID, None
        validate_packet(packet)
        if self.preferences or packet.preferences or packet.state is not None:
            packet = replace(packet, preferences=self.preferences, state=None)
        if heuristic >= 0:
            try:
                matched = self.spec.heuristics[heuristic].match(packet)
            except BaseException:
                return CALLBACK, None
            if type(matched) is not bool:
                return INVALID, None
            if not matched:
                return REJECT, None
        if self.state is not None:
            if not packet.number:
                return INVALID, None
            return self.state.dissect(packet, self._decode)
        if self.cache is not None and heuristic < 0:
            return self.cache.dissect(packet, self._decode)
        return self._decode(packet)


class Runtime:
    """One frozen bundle. In-flight callbacks retain their original generation."""

    def __init__(self, specs: tuple[ProtocolSpec, ...]):
        self._lock = Lock()
        self._active = [
            _Generation(spec, {field.id: i for i, field in enumerate(spec.fields)},
                        MappingProxyType({p.name: p.default for p in spec.preferences}))
            for spec in specs
        ]

    def _lookup(self, id: int) -> _Generation:
        if type(id) is not int or not 0 <= id < len(self._active):
            raise ValueError("invalid protocol slot")
        return self._active[id]

    def dispatch(self, id: int, heuristic: int, packet: Packet) -> _Reply:
        try:
            with self._lock:
                generation = self._lookup(id)
            return generation.dispatch(heuristic, packet)
        except (ValueError, TypeError):
            return INVALID, None
        except (StateLimitError, MemoryError):
            return FAILURE, None

    def preferences(self, id: int, values: tuple[bool | str | int, ...]) -> None:
        with self._lock:
            old = self._lookup(id)
            specs = old.spec.preferences
            if type(values) is not tuple or len(values) != len(specs):
                raise ValueError("invalid preference snapshot")
            snapshot = {}
            for pref, value in zip(specs, values):
                validate_preference(pref, value)
                snapshot[pref.name] = value
            if snapshot != old.preferences:
                self._active[id] = _Generation(old.spec, old.slots, MappingProxyType(snapshot))

    def reset(self) -> None:
        with self._lock:
            self._active = [
                _Generation(g.spec, g.slots, g.preferences) if g.state or g.cache else g
                for g in self._active
            ]
