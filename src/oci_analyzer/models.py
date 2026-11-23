from __future__ import annotations

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ResolvedOCI:
    layout: Path
    source: str
    ref: str | None = None
    platform: str | None = None
    conversion: dict[str, str] | None = None
    temporary_dir: Any | None = None


@dataclass(frozen=True)
class LayerInfo:
    index: int
    blob_digest: str
    media_type: str
    size: int
    diff_id: str


@dataclass(frozen=True)
class TarEntry:
    layer_index: int
    entry_index: int
    path: str
    entry_type: str
    size: int
    link_target: str | None
    content_sha256: str | None
    blob_digest: str
    # TAR representation may be regular while OCI semantics classify whiteout/opaque.
    tar_entry_type: str | None = None


@dataclass(frozen=True)
class ImagePlan:
    layout: Path
    manifest_digest: str
    platform: str | None
    layers: list[LayerInfo]


@dataclass(frozen=True)
class FileVersion:
    version_id: str
    original_path: str
    layer_index: int
    entry_index: int
    blob_digest: str
    size: int
    content_sha256: str


@dataclass(frozen=True)
class RetireEvent:
    version_id: str
    reason: str
    cause_layer: int
    cause_path: str


@dataclass
class FSNode:
    # Filesystem type, not TAR header type. A TAR hardlink is a regular file here.
    entry_type: str
    layer_index: int
    active_version_id: str | None = None
    size: int | None = None
    content_sha256: str | None = None
    link_target: str | None = None
    # Payload provenance; hardlinks have this but never own active_version_id.
    content_version_id: str | None = None
    # Retain TAR/provenance distinction for hardlink aliases and inode grouping.
    tar_entry_type: str | None = None
    inode_key: str | None = None
    owns_payload: bool = False


@dataclass(frozen=True)
class ResidualFinding:
    version: FileVersion
    event: RetireEvent
    final_path_status: str
    same_content_visible: bool


@dataclass
class AnalysisResult:
    plan: ImagePlan
    entries: list[TarEntry]
    final_fs: dict[str, FSNode]
    versions: list[FileVersion]
    events: dict[str, RetireEvent]
    findings: list[ResidualFinding]
    status: str = "complete"
    warnings: list[str] = field(default_factory=list)
    # Present only for local Docker Engine input. Existing OCI reports retain
    # their schema-v1 fields unchanged.
    source_metadata: dict[str, str] | None = None
    temporary_dir: Any | None = None

    def cleanup(self) -> None:
        if self.temporary_dir is not None:
            self.temporary_dir.cleanup()


def jsonable(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "__dataclass_fields__"):
        return {key: jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {key: jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [jsonable(item) for item in value]
    return value
