"""Startup-only registration. Each embedded interpreter owns exactly one bundle."""

import os
import runpy
from pathlib import Path
from threading import get_ident

from .model import Packet, ProtocolSpec
from .validation import normalize_spec, validate_registry


class Registry:
    def __init__(self):
        self._owner = get_ident()
        self._specs: list[ProtocolSpec] = []
        self._frozen = False

    def _require_open(self) -> None:
        if self._frozen or self._owner != get_ident():
            raise RuntimeError("register protocols on the host thread before freeze")

    def register(self, spec: ProtocolSpec) -> None:
        self._require_open()
        self._specs.append(normalize_spec(spec, self._specs))

    def freeze(self) -> tuple[ProtocolSpec, ...]:
        self._require_open()
        self._frozen = True
        specs = tuple(self._specs)
        if not specs:
            raise ValueError("no registered protocols")
        validate_registry(specs)
        for spec in specs:
            if spec.setup is not None:
                spec.setup()
        return specs


_registry = Registry()
register = _registry.register


def _load(paths: str):
    """Called once by the native adapter, never on a capture reset."""
    from .runtime import Runtime

    scripts = [Path(name) for name in paths.split(os.pathsep)]
    for path in scripts:
        if not path.is_absolute() or path.suffix != '.py' or not path.is_file():
            raise ValueError("WIREBRIDGE_SCRIPTS requires absolute paths to trusted .py files")
    for script in scripts:
        runpy.run_path(os.fspath(script))
    specs = _registry.freeze()
    return specs, Runtime(specs)
