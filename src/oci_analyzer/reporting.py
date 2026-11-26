from __future__ import annotations

import json
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path

from .errors import ReportingError
from .models import AnalysisResult, jsonable


def report_dict(result: AnalysisResult) -> dict:
    report = {"schema_version": 1, "status": result.status, "manifest_digest": result.plan.manifest_digest,
            "platform": result.plan.platform, "layers": len(result.plan.layers), "tar_entries": len(result.entries),
            "regular_versions": len(result.versions), "residual_count": len(result.findings),
            "findings": [{"version_id": item.version.version_id, "original_path": item.version.original_path,
                "layer_index": item.version.layer_index, "tar_entry_index": item.version.entry_index,
                "source_blob_digest": item.version.blob_digest, "content_sha256": item.version.content_sha256,
                "size": item.version.size, "retirement_reason": item.event.reason, "cause_layer": item.event.cause_layer,
                "cause_path": item.event.cause_path, "final_path_status": item.final_path_status,
                "same_content_visible": item.same_content_visible} for item in result.findings],
            "final_filesystem": jsonable(result.final_fs), "warnings": result.warnings}
    if result.source_metadata:
        report["source"] = {**result.source_metadata, "manifest_digest": result.plan.manifest_digest,
                            "platform": result.plan.platform}
    return report


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _source_inodes(layout: Path) -> set[tuple[int, int]]:
    """Include source link targets so report output cannot replace an alias."""
    found: set[tuple[int, int]] = set()
    try:
        for directory, _dirs, names in os.walk(layout, followlinks=False):
            for name in names:
                item = os.stat(Path(directory) / name, follow_symlinks=True)
                if stat.S_ISREG(item.st_mode):
                    found.add((item.st_dev, item.st_ino))
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot inspect OCI source: {exc.strerror or exc}") from exc
    return found


def _open_output_parent(target: Path) -> tuple[int, str]:
    """Open existing report parent through non-symlink directory descriptors."""
    if ".." in target.parts or not target.name or target.name in {".", ".."}:
        raise ReportingError("report_write_failed: unsafe report output path")
    parts = list(target.parts)
    try:
        if target.is_absolute():
            fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
            parts = parts[1:]
        else:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot open output base: {exc.strerror or exc}") from exc
    try:
        for part in parts[:-1]:
            if part in {"", "."}:
                continue
            flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except OSError as exc:
        os.close(fd)
        raise ReportingError(f"report_write_failed: cannot use output parent: {exc.strerror or exc}") from exc
    except Exception:
        os.close(fd)
        raise


def _matches(parent_fd: int, name: str, expected: os.stat_result) -> bool:
    try:
        item = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot inspect temporary report: {exc.strerror or exc}") from exc
    return stat.S_ISREG(item.st_mode) and (item.st_dev, item.st_ino) == (expected.st_dev, expected.st_ino)


def _safe_unlink(parent_fd: int, name: str | None, expected: os.stat_result | None) -> None:
    if name and expected and _matches(parent_fd, name, expected):
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError as exc:
            raise ReportingError(f"report_write_failed: cannot remove temporary report: {exc.strerror or exc}") from exc


def _assert_safe_target(layout: Path, target: Path, parent_fd: int, name: str,
                        source_inodes: set[tuple[int, int]]) -> None:
    root = layout.resolve(strict=False)
    if _is_within(target.absolute(), root) or _is_within(target.resolve(strict=False), root):
        raise ReportingError("report_write_failed: output path is inside OCI source layout")
    try:
        parent_path = Path(os.readlink(f"/proc/self/fd/{parent_fd}")).resolve(strict=False)
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot inspect output parent: {exc.strerror or exc}") from exc
    if _is_within(parent_path, root):
        raise ReportingError("report_write_failed: output path is inside OCI source layout")
    try:
        item = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot inspect output path: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(item.st_mode):
        raise ReportingError("report_write_failed: output path is symlink")
    if not stat.S_ISREG(item.st_mode):
        raise ReportingError("report_write_failed: output path is not a regular file")
    if (item.st_dev, item.st_ino) in source_inodes:
        raise ReportingError("report_write_failed: output path aliases OCI source file")


def write_report(result: AnalysisResult, destination: str | Path) -> None:
    """Atomically replace a safe report target without touching OCI source files."""
    target = Path(destination)
    try:
        payload = (json.dumps(report_dict(result), indent=2, sort_keys=True) + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReportingError(f"report_write_failed: cannot serialize report: {exc}") from exc
    root = result.plan.layout.resolve(strict=False)
    try:
        inside_source = _is_within(target.absolute(), root) or _is_within(target.resolve(strict=False), root)
    except OSError as exc:
        raise ReportingError(f"report_write_failed: cannot resolve output path: {exc.strerror or exc}") from exc
    if inside_source:
        raise ReportingError("report_write_failed: output path is inside OCI source layout")
    source_inodes = _source_inodes(root)
    parent_fd, name = _open_output_parent(target)
    temp_fd: int | None = None
    temp_name: str | None = None
    temp_stat: os.stat_result | None = None
    commit_name: str | None = None
    try:
        _assert_safe_target(result.plan.layout, target, parent_fd, name, source_inodes)
        try:
            temp_fd, temporary_path = tempfile.mkstemp(prefix=".oci-report-", dir=f"/proc/self/fd/{parent_fd}")
            temp_name = Path(temporary_path).name
            temp_stat = os.fstat(temp_fd)
            with os.fdopen(os.dup(temp_fd), "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as exc:
            raise ReportingError(f"report_write_failed: cannot write temporary report: {exc.strerror or exc}") from exc
        # Link verified inode first. A failed write/link leaves old report intact.
        for _ in range(16):
            candidate = ".oci-report-commit-" + secrets.token_hex(16)
            try:
                os.link(f"/proc/self/fd/{temp_fd}", candidate, dst_dir_fd=parent_fd, follow_symlinks=True)
                commit_name = candidate
                break
            except FileExistsError:
                continue
            except OSError as exc:
                raise ReportingError(f"report_write_failed: cannot stage report commit: {exc.strerror or exc}") from exc
        if commit_name is None or temp_stat is None or not _matches(parent_fd, commit_name, temp_stat):
            raise ReportingError("report_write_failed: report commit identity mismatch")
        _assert_safe_target(result.plan.layout, target, parent_fd, name, source_inodes)
        try:
            os.replace(commit_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except OSError as exc:
            raise ReportingError(f"report_write_failed: cannot finalize report: {exc.strerror or exc}") from exc
        commit_name = None
    finally:
        if temp_fd is not None:
            try:
                os.close(temp_fd)
            except OSError:
                if sys.exc_info()[0] is None:
                    raise ReportingError("report_write_failed: cannot close temporary report")
        try:
            _safe_unlink(parent_fd, temp_name, temp_stat)
            _safe_unlink(parent_fd, commit_name, temp_stat)
        finally:
            try:
                os.close(parent_fd)
            except OSError:
                pass
