"""Deterministic multi-source telemetry generator."""

from .simulator import (
    CampaignManifest,
    GeneratedDataset,
    generate_dataset,
    write_dataset,
)

__all__ = [
    "CampaignManifest",
    "GeneratedDataset",
    "generate_dataset",
    "write_dataset",
]
