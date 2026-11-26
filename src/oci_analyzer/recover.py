from __future__ import annotations

import hashlib
import os
import stat
import sys
import tarfile
import tempfile
import secrets
from pathlib import Path

from .errors import IntegrityError, RecoveryError
from .models import AnalysisResult
from .oci_reader import open_layer_stream, safe_tar_path


def _open_output_parent(target: Path) -> tuple[int, str]:
    """Open/create parent chain without following symlinks (Linux openat path)."""
    if ".." in target.parts or not target.name or target.name in {".", ".."}:
        raise RecoveryError("unsafe output path")
    parts = list(target.parts)
    try:
        if target.is_absolute():
            fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
            parts = parts[1:]
        else:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise RecoveryError(f"cannot open output base directory: {exc.strerror or exc}") from exc
    try:
        for part in parts[:-1]:
            if part in {"", "."}:
                continue
            try:
                os.mkdir(part, mode=0o700, dir_fd=fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise RecoveryError(f"cannot create output parent {part}: {exc.strerror or exc}") from exc
            flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise RecoveryError(f"cannot use output parent {part}: {exc.strerror or exc}") from exc
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except Exception:
        os.close(fd)
        raise


def _target_exists(parent_fd: int, name: str) -> bool:
    try:
        mode = os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RecoveryError(f"cannot inspect output path: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(mode):
        raise RecoveryError("output path is symlink")
    if not stat.S_ISREG(mode):
        raise RecoveryError("output path exists but is not a regular file")
    return True


def _temporary_name_matches(parent_fd: int, name: str, temp_stat: os.stat_result) -> bool:
    """Never unlink or rename a pathname substituted after mkstemp."""
    try:
        candidate = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RecoveryError(f"cannot inspect recovery temporary file: {exc.strerror or exc}") from exc
    return (stat.S_ISREG(candidate.st_mode) and candidate.st_dev == temp_stat.st_dev
            and candidate.st_ino == temp_stat.st_ino)


def _safe_unlink_temporary(parent_fd: int, name: str, temp_stat: os.stat_result) -> None:
    if _temporary_name_matches(parent_fd, name, temp_stat):
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError as exc:
            raise RecoveryError(f"cannot remove recovery temporary file: {exc.strerror or exc}") from exc


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _source_inodes(layout: Path) -> set[tuple[int, int]]:
    """Deny aliases of source files, including targets of hostile source links.

    Reader rejects symlinked mandatory metadata. This extra coverage still keeps
    an already-analyzed layout from being used to overwrite a link target after
    an attacker swaps source metadata before Recover starts.
    """
    found: set[tuple[int, int]] = set()
    try:
        for directory, _dirs, names in os.walk(layout, followlinks=False):
            for name in names:
                try:
                    item = os.stat(Path(directory) / name, follow_symlinks=True)
                except OSError as exc:
                    raise RecoveryError(f"cannot inspect OCI source layout: {exc.strerror or exc}") from exc
                if stat.S_ISREG(item.st_mode):
                    found.add((item.st_dev, item.st_ino))
    except OSError as exc:
        raise RecoveryError(f"cannot inspect OCI source layout: {exc.strerror or exc}") from exc
    return found


def _assert_safe_output_target(layout: Path, target: Path) -> set[tuple[int, int]]:
    root = layout.resolve(strict=False)
    # resolve catches existing symlink traversal; absolute catches lexical children.
    if _is_within(target.absolute(), root) or _is_within(target.resolve(strict=False), root):
        raise RecoveryError("output path is inside OCI source layout")
    return _source_inodes(root)


def _assert_not_source_alias(parent_fd: int, name: str, source_inodes: set[tuple[int, int]]) -> None:
    try:
        item = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RecoveryError(f"cannot inspect output path: {exc.strerror or exc}") from exc
    if (item.st_dev, item.st_ino) in source_inodes:
        raise RecoveryError("output path aliases OCI source file")


def _link_verified_fd(temp_fd: int, parent_fd: int, name: str) -> None:
    """Hard-link verified open inode, never temporary pathname."""
    os.link(f"/proc/self/fd/{temp_fd}", name, dst_dir_fd=parent_fd, follow_symlinks=True)


def recover(result: AnalysisResult, version_id: str, output: str | Path, overwrite: bool = False) -> dict:
    version = next((item for item in result.versions if item.version_id == version_id), None)
    if not version:
        raise RecoveryError(f"version not found: {version_id}")
    target = Path(output)
    source_inodes = _assert_safe_output_target(result.plan.layout, target)
    parent_fd, name = _open_output_parent(target)
    temp_name: str | None = None
    temp_base: str | None = None
    temp_fd: int | None = None
    temp_stat: os.stat_result | None = None
    commit_base: str | None = None
    try:
        # Parent may have been raced since lexical check. Verify opened directory too.
        parent_path = Path(os.readlink(f"/proc/self/fd/{parent_fd}")).resolve(strict=False)
        if _is_within(parent_path, result.plan.layout.resolve(strict=False)):
            raise RecoveryError("output path is inside OCI source layout")
        _assert_not_source_alias(parent_fd, name, source_inodes)
        existing = _target_exists(parent_fd, name)
        if existing and not overwrite:
            raise RecoveryError("output exists; use --overwrite")
        layer = result.plan.layers[version.layer_index]
        descriptor = {"digest": layer.blob_digest, "size": layer.size, "mediaType": layer.media_type}
        found = False
        digest = hashlib.sha256()
        size = 0
        with open_layer_stream(result.plan.layout, descriptor) as raw:
            try:
                with tarfile.open(fileobj=raw, mode="r|") as archive:
                    for index, member in enumerate(archive):
                        if index != version.entry_index:
                            continue
                        if safe_tar_path(member.name) != version.original_path or not member.isreg() or member.size != version.size:
                            raise RecoveryError("TAR provenance mismatch")
                        try:
                            temp_fd, temp_name = tempfile.mkstemp(prefix=".oci-recover-", dir=f"/proc/self/fd/{parent_fd}")
                        except OSError as exc:
                            raise RecoveryError(f"cannot create recovery temporary file: {exc.strerror or exc}") from exc
                        try:
                            temp_stat = os.fstat(temp_fd)
                        except OSError as exc:
                            raise RecoveryError(f"cannot inspect recovery temporary file: {exc.strerror or exc}") from exc
                        temp_base = Path(temp_name).name
                        try:
                            # Keep mkstemp descriptor open. Re-opening `temp_name` would
                            # allow a symlink substitution between close and use.
                            # Give buffered file object a duplicate; retain original
                            # descriptor for secure final link via /proc/self/fd.
                            with os.fdopen(os.dup(temp_fd), "wb") as handle:
                                stream = archive.extractfile(member)
                                if stream is None:
                                    raise RecoveryError("TAR payload unavailable")
                                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                                    size += len(chunk)
                                    digest.update(chunk)
                                    handle.write(chunk)
                                handle.flush()
                                os.fsync(handle.fileno())
                        except OSError as exc:
                            raise RecoveryError(f"cannot write recovery output: {exc.strerror or exc}") from exc
                        found = True
                    # Continue archive iteration so layer DiffID and gzip trailer are checked.
            except (tarfile.TarError, OSError, EOFError) as exc:
                # A parser error can be caused by a changed compressed
                # blob. Surface descriptor mismatch for exact bytes first.
                try:
                    raw.verify_compressed()
                except IntegrityError:
                    raise
                raise RecoveryError("invalid TAR layer during recovery") from exc
        if "sha256:" + raw.digest.hexdigest() != layer.diff_id:
            raise RecoveryError("DiffID verification failed")
        if not found:
            raise RecoveryError("TAR entry not found")
        if size != version.size or "sha256:" + digest.hexdigest() != version.content_sha256:
            raise RecoveryError("content hash verification failed")
        if temp_fd is None or temp_stat is None or temp_base is None:
            raise RecoveryError("recovery temporary file unavailable")
        try:
            _assert_not_source_alias(parent_fd, name, source_inodes)
            if overwrite:
                # Create a private commit name from verified FD first. os.replace then
                # atomically commits while preserving old output on any prior failure.
                for _ in range(16):
                    candidate = ".oci-recover-commit-" + secrets.token_hex(16)
                    try:
                        _link_verified_fd(temp_fd, parent_fd, candidate)
                        commit_base = candidate
                        break
                    except FileExistsError:
                        continue
                if commit_base is None:
                    raise RecoveryError("cannot reserve recovery commit name")
                if not _temporary_name_matches(parent_fd, commit_base, temp_stat):
                    raise RecoveryError("recovery commit file identity mismatch")
                _assert_not_source_alias(parent_fd, name, source_inodes)
                os.replace(commit_base, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                commit_base = None
            else:
                # Atomic no-replace. A concurrently-created target produces FileExistsError.
                _link_verified_fd(temp_fd, parent_fd, name)
            final_stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if (not stat.S_ISREG(final_stat.st_mode) or final_stat.st_dev != temp_stat.st_dev
                    or final_stat.st_ino != temp_stat.st_ino):
                raise RecoveryError("final recovery output is not verified temporary file")
            _safe_unlink_temporary(parent_fd, temp_base, temp_stat)
        except FileExistsError as exc:
            raise RecoveryError("output exists; use --overwrite") from exc
        except OSError as exc:
            raise RecoveryError(f"cannot finalize recovery output: {exc.strerror or exc}") from exc
        temp_name = None
    except FileExistsError as exc:
        raise RecoveryError("output exists; use --overwrite") from exc
    finally:
        if temp_fd is not None:
            try:
                os.close(temp_fd)
            except OSError as exc:
                if sys.exc_info()[0] is None:
                    raise RecoveryError(f"cannot close recovery temporary file: {exc.strerror or exc}") from exc
        if temp_base and temp_stat:
            try:
                _safe_unlink_temporary(parent_fd, temp_base, temp_stat)
            except RecoveryError:
                # Do not hide validation/write failure. A lone cleanup failure is reportable.
                if sys.exc_info()[0] is None:
                    raise
        if commit_base and temp_stat:
            try:
                _safe_unlink_temporary(parent_fd, commit_base, temp_stat)
            except RecoveryError:
                if sys.exc_info()[0] is None:
                    raise
        try:
            os.close(parent_fd)
        except OSError:
            # Descriptor is private to this operation; do not mask a more useful result.
            pass
    return {"status": "VERIFIED", "version_id": version_id, "output": str(target), "sha256": version.content_sha256, "size": version.size}
