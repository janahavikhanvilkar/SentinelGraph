"""OCSF normalization and canonical entity alias resolution."""

from .normalizer import (
    NormalizationResult,
    OCSFNormalizer,
    canonicalize_host,
    canonicalize_ip,
    canonicalize_process,
    canonicalize_resource,
    canonicalize_user,
)

__all__ = [
    "NormalizationResult",
    "OCSFNormalizer",
    "canonicalize_host",
    "canonicalize_ip",
    "canonicalize_process",
    "canonicalize_resource",
    "canonicalize_user",
]
