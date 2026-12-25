"""Register trusted Python dissectors for the WireBridge EPAN adapter."""

from . import model as _model
from .model import *
from .registry import register

__all__ = [*_model.__all__, "register"]
