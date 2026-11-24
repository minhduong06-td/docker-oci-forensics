from __future__ import annotations

from .models import FSNode, FileVersion, ResidualFinding, RetireEvent


def find_residuals(state: dict[str, FSNode], versions: list[FileVersion], events: dict[str, RetireEvent]) -> list[ResidualFinding]:
    visible_hashes = {node.content_sha256 for node in state.values() if node.entry_type == "regular" and node.content_sha256}
    findings = []
    for version in versions:
        current = state.get(version.original_path)
        if current and current.active_version_id == version.version_id:
            continue
        event = events.get(version.version_id)
        if not event:
            continue
        findings.append(ResidualFinding(version, event, current.entry_type if current else "absent", version.content_sha256 in visible_hashes))
    return findings
