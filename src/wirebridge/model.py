"""Public, native-pointer-free dissector API."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import Protocol

__all__ = [
    'ONE_MORE_SEGMENT', 'FieldType', 'Display', 'Encoding', 'BindingKind',
    'PreferenceKind', 'ExpertGroup', 'ExpertSeverity', 'StateScope', 'State',
    'Timestamp', 'FieldSpec', 'Binding', 'TableSpec', 'HeuristicBinding',
    'PreferenceSpec', 'CachePolicy', 'ProtocolSpec', 'Packet', 'ChildCall',
    'ResultField', 'Result',
]

ONE_MORE_SEGMENT = -1


class FieldType(IntEnum):
    NONE = 0
    BOOL = 1
    UINT8 = 2
    UINT16 = 3
    UINT32 = 4
    UINT64 = 5
    INT8 = 6
    INT16 = 7
    INT32 = 8
    INT64 = 9
    STRING = 10
    CSTRING = 11
    BYTES = 12
    IPV4 = 13
    IPV6 = 14
    MAC = 15
    FLOAT = 16
    DOUBLE = 17
    TIME = 18
    BITS = 19
    EXPERT = 20


class Display(IntEnum):
    NONE = 0
    DECIMAL = 1
    HEX = 2


class Encoding(IntEnum):
    DEFAULT = 0
    BIG_ENDIAN = 1
    LITTLE_ENDIAN = 2
    UTF8 = 3
    ASCII = 4


class BindingKind(IntEnum):
    UINT = 0
    STRING = 1
    DECODE_AS = 2


class PreferenceKind(IntEnum):
    BOOL = 0
    UINT = 1
    STRING = 2
    PORT = 3


class ExpertGroup(IntEnum):
    NONE = 0
    CHECKSUM = 1
    SEQUENCE = 2
    RESPONSE_CODE = 3
    REQUEST_CODE = 4
    UNDECODED = 5
    REASSEMBLE = 6
    MALFORMED = 7
    DEBUG = 8
    PROTOCOL = 9
    SECURITY = 10
    COMMENTS = 11
    DECRYPTION = 12
    ASSUMPTION = 13
    DEPRECATED = 14
    RECEIVE = 15
    INTERFACE = 16
    DISSECTOR_BUG = 17


class ExpertSeverity(IntEnum):
    NONE = 0
    COMMENT = 1
    CHAT = 2
    NOTE = 3
    WARN = 4
    ERROR = 5


class StateScope(IntEnum):
    CAPTURE = 0
    CONVERSATION = 1
    FRAME = 2


class State(Protocol):
    """A transaction confined to one stateful dissection."""

    def get(self, scope: StateScope, key: str) -> bytes | None: ...
    def set(self, scope: StateScope, key: str, value: bytes) -> None: ...
    def delete(self, scope: StateScope, key: str) -> None: ...
    def saved_frame(self, key: str) -> bytes | None: ...

    @property
    def replay(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class Timestamp:
    seconds: int
    nanos: int = 0


@dataclass(frozen=True, slots=True)
class FieldSpec:
    id: int
    name: str
    filter: str
    type: FieldType
    display: Display = Display.NONE
    encoding: Encoding = Encoding.DEFAULT
    blurb: str = ''
    bitmask: int = 0
    values: Mapping[int, str] = field(default_factory=dict)
    group: ExpertGroup = ExpertGroup.NONE
    severity: ExpertSeverity = ExpertSeverity.NONE


@dataclass(frozen=True, slots=True)
class Binding:
    table: str
    kind: BindingKind = BindingKind.UINT
    uint: int = 0
    string: str = ''


@dataclass(frozen=True, slots=True)
class TableSpec:
    table: str
    name: str
    kind: BindingKind = BindingKind.UINT


@dataclass(frozen=True, slots=True)
class PreferenceSpec:
    name: str
    title: str
    kind: PreferenceKind
    default: bool | int | str
    description: str = ''
    table: str = ''


@dataclass(frozen=True, slots=True)
class CachePolicy:
    enabled: bool = False
    max_entries: int = 256
    max_bytes: int = 4194304


@dataclass(frozen=True, slots=True)
class Packet:
    data: bytes
    number: int = 0
    src: str = ''
    dst: str = ''
    has_ports: bool = False
    src_port: int = 0
    dst_port: int = 0
    layers: Sequence[str] = ()
    reported_length: int | None = None
    visited: bool = False
    selector: int = 0
    string_selector: str = ''
    buffer_offset: int = 0
    can_desegment: bool = False
    conversation_id: int = 0
    protocol_layer: int = 0
    state: State | None = None
    preferences: Mapping[str, bool | int | str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if self.reported_length is None:
            object.__setattr__(self, 'reported_length', len(self.data))
        if type(self.layers) is list:
            object.__setattr__(self, 'layers', tuple(self.layers))
        if type(self.preferences) is dict:
            object.__setattr__(self, 'preferences', MappingProxyType(self.preferences.copy()))

    @property
    def captured_length(self) -> int:
        return len(self.data)


@dataclass(frozen=True, slots=True)
class HeuristicBinding:
    parent: str
    name: str
    match: Callable[[Packet], bool]
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class ChildCall:
    offset: int
    length: int
    handle: str = ''
    binding: Binding | None = None


@dataclass(frozen=True, slots=True)
class ResultField:
    id: int
    offset: int
    length: int
    children: Sequence[ResultField] = ()
    value: int | bool | str | float | bytes | Timestamp | None = None
    generated: bool = False
    bit_offset: int = 0
    bit_length: int = 0
    message: str = ''


@dataclass(frozen=True, slots=True)
class Result:
    accepted: bool = False
    consumed: int = 0
    protocol: str = ''
    info: str = ''
    fields: Sequence[ResultField] = ()
    calls: Sequence[ChildCall] = ()
    desegment_offset: int = 0
    desegment_length: int = 0


@dataclass(frozen=True, slots=True)
class ProtocolSpec:
    name: str
    short_name: str
    filter: str
    dissect: Callable[[Packet], Result]
    fields: Sequence[FieldSpec] = ()
    bindings: Sequence[Binding] = ()
    heuristics: Sequence[HeuristicBinding] = ()
    tables: Sequence[TableSpec] = ()
    preferences: Sequence[PreferenceSpec] = ()
    setup: Callable[[], None] | None = None
    stateful: bool = False
    cache: CachePolicy = CachePolicy()
