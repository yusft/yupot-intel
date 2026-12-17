"""yupot-intel - YusfPot honeypot loglarından tehdit istihbaratı."""
from .analyze import analyze
from .model import Intel, IPIntel

__all__ = ["analyze", "Intel", "IPIntel"]
