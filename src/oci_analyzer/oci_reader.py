from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import re
import os
import stat
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .errors import IntegrityError, SelectionError, UnsupportedError
from .models import ImagePlan, LayerInfo, ResolvedOCI, TarEntry

OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
TAR = "application/vnd.oci.image.layer.v1.tar"
TAR_GZIP = TAR + "+gzip"
DOCKER_TAR = "application/vnd.docker.image.rootfs.diff.tar"
DOCKER_TAR_GZIP = DOCKER_TAR + ".gzip"
# OCI Image Spec v1.1.1 defines the current layout header as 1.0.0.
# Do not imply support for a later layout revision which this reader has not tested.
SUPPORTED_LAYOUT_VERSIONS = {"1.0.0"}
MAX_INDEX_DEPTH = 16
MAX_INDEX_NODES = 1024
MAX_LAYER_UNCOMPRESSED = int(os.environ.get("OCI_ANALYZER_MAX_LAYER_UNCOMPRESSED", str(8 * 1024 * 1024 * 1024)))
MAX_JSON_BLOB = int(os.environ.get("OCI_ANALYZER_MAX_JSON_BLOB", str(16 * 1024 * 1024)))


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def validate_descriptor(descriptor: object, context: str) -> dict:
    """Validate mandatory OCI descriptor fields before any direct indexing."""
    if not isinstance(descriptor, dict):
        raise IntegrityError(f"invalid_descriptor_type: {context}")
    for field in ("mediaType", "digest", "size"):
        if field not in descriptor:
            raise IntegrityError(f"missing_descriptor_{field}: {context}")
    media_type, digest, size = descriptor["mediaType"], descriptor["digest"], descriptor["size"]
    if not isinstance(media_type, str) or not media_type:
        raise IntegrityError(f"invalid_descriptor_mediaType: {context}")
    if not isinstance(digest, str):
        raise IntegrityError(f"invalid_descriptor_digest: {context}")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise IntegrityError(f"unsupported_or_invalid_digest: {context}")
    # bool subclasses int in Python but is invalid for OCI descriptor size.
    if type(size) is not int or size < 0:
        raise IntegrityError(f"invalid_descriptor_size: {context}")
    return descriptor


def _blob_path(layout: Path, digest: str) -> Path:
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise IntegrityError("unsupported_or_invalid_digest")
    _, encoded = digest.split(":", 1)
    root = (layout / "blobs" / "sha256").resolve(strict=False)
    candidate = root / encoded
    # Blob names are fixed SHA-256 hex. Refuse symlinked directories/files.
    if (layout / "blobs").is_symlink() or (layout / "blobs" / "sha256").is_symlink() or root.is_symlink() or candidate.is_symlink() or candidate.parent.resolve(strict=False) != root:
        raise IntegrityError("unsafe_blob_path")
    return candidate


def _open_blob(layout: Path, digest: str):
    path = _blob_path(layout, digest)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except OSError as exc:
        raise IntegrityError(f"missing or unsafe blob: {digest}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IntegrityError(f"missing or unsafe blob: {digest}")
        stream = os.fdopen(fd, "rb")
        fd = -1
        return stream
    except OSError as exc:
        raise IntegrityError(f"cannot inspect blob: {digest}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                # Preserve descriptor integrity result; no data is trusted after a
                # failed inspection either way.
                pass


def verify_descriptor(layout: Path, descriptor: dict, context: str = "descriptor") -> Path:
    descriptor = validate_descriptor(descriptor, context)
    path = _blob_path(layout, descriptor["digest"])
    digest = hashlib.sha256()
    size = 0
    with _open_blob(layout, descriptor["digest"]) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    if size != descriptor["size"]:
        raise IntegrityError(f"descriptor_size_mismatch: {descriptor['digest']}")
    if "sha256:" + digest.hexdigest() != descriptor["digest"]:
        raise IntegrityError(f"descriptor_digest_mismatch: {descriptor['digest']}")
    return path


def read_descriptor(layout: Path, descriptor: dict, context: str = "descriptor") -> bytes:
    """Read and verify one small JSON blob from the same open descriptor.

    Do not call ``verify_descriptor`` and then reopen the file: a changed blob
    between those opens would otherwise be parsed without verification.
    """
    descriptor = validate_descriptor(descriptor, context)
    if descriptor["size"] > MAX_JSON_BLOB:
        raise IntegrityError("json_blob_too_large")
    digest = hashlib.sha256()
    size = 0
    data = bytearray()
    try:
        with _open_blob(layout, descriptor["digest"]) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(chunk)
                if size > MAX_JSON_BLOB:
                    raise IntegrityError("json_blob_too_large")
                digest.update(chunk)
                data.extend(chunk)
    except OSError as exc:
        raise IntegrityError(f"cannot read descriptor blob: {descriptor['digest']}") from exc
    if size != descriptor["size"]:
        raise IntegrityError(f"descriptor_size_mismatch: {descriptor['digest']}")
    if "sha256:" + digest.hexdigest() != descriptor["digest"]:
        raise IntegrityError(f"descriptor_digest_mismatch: {descriptor['digest']}")
    return bytes(data)


def _platform_string(descriptor: dict) -> str | None:
    data = descriptor.get("platform")
    if not data:
        return None
    if (not isinstance(data, dict) or not isinstance(data.get("os"), str)
            or not isinstance(data.get("architecture"), str)
            or (data.get("variant") is not None and not isinstance(data.get("variant"), str))):
        raise IntegrityError("invalid_platform_descriptor")
    value = f"{data.get('os')}/{data.get('architecture')}"
    return value + (f"/{data['variant']}" if data.get("variant") else "")


def _ref_name(descriptor: dict) -> str | None:
    annotations = descriptor.get("annotations", {})
    if annotations is None:
        return None
    if not isinstance(annotations, dict):
        raise IntegrityError("invalid_manifest_descriptor")
    value = annotations.get("org.opencontainers.image.ref.name")
    if value is not None and not isinstance(value, str):
        raise IntegrityError("invalid_manifest_descriptor")
    return value


def select_manifest(index: dict, ref: str | None, platform: str | None) -> dict:
    """Select direct manifest descriptor. Nested traversal is handled by read_image."""
    manifests = index.get("manifests")
    if not isinstance(manifests, list):
        raise IntegrityError("invalid_index_manifests")
    for position, item in enumerate(manifests):
        validate_descriptor(item, f"index.manifests[{position}]")
    choices = [item for item in manifests if item.get("mediaType") == OCI_MANIFEST]
    if ref:
        choices = [item for item in choices if _ref_name(item) == ref]
    if platform:
        choices = [item for item in choices if _platform_string(item) == platform]
    if len(choices) != 1:
        available = [{"ref": _ref_name(item), "platform": _platform_string(item)} for item in choices]
        raise SelectionError(f"manifest selection is ambiguous or absent; matches={available}")
    return choices[0]


def _validate_index(index: dict, label: str = "index") -> list[dict]:
    if index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
        raise IntegrityError(f"invalid_{label}_structure")
    descriptors = index["manifests"]
    for position, item in enumerate(descriptors):
        validate_descriptor(item, f"{label}.manifests[{position}]")
    return descriptors


def _manifest_candidates(layout: Path, index: dict, ref: str | None) -> list[tuple[dict, str | None]]:
    """Walk validated index descriptors. Index blobs are verified before parsing."""
    candidates: list[tuple[dict, str | None]] = []
    index_cache: dict[str, dict] = {}
    active_indexes: set[str] = set()
    nodes = 0

    def walk(current: dict, inherited_ref: str | None, depth: int) -> None:
        nonlocal nodes
        if depth > MAX_INDEX_DEPTH:
            raise IntegrityError("nested_index_depth_limit")
        for descriptor in _validate_index(current):
            media_type = descriptor.get("mediaType")
            effective_ref = _ref_name(descriptor) or inherited_ref
            if media_type == OCI_MANIFEST:
                if ref is None or effective_ref == ref:
                    candidates.append((descriptor, effective_ref))
                continue
            if media_type != OCI_INDEX:
                # Auxiliary descriptors cannot make valid manifest selection fail.
                continue
            nodes += 1
            if nodes > MAX_INDEX_NODES:
                raise IntegrityError("nested_index_node_limit")
            digest = descriptor.get("digest")
            if not isinstance(digest, str):
                raise IntegrityError("invalid descriptor digest")
            # A shared child index is valid. Only a descriptor already on current
            # recursion stack is a cycle; cache avoids re-reading verified blob.
            if digest in active_indexes:
                raise IntegrityError("nested_index_cycle")
            active_indexes.add(digest)
            try:
                nested = index_cache.get(digest)
                if nested is None:
                    nested = _load_json(read_descriptor(layout, descriptor, "nested index descriptor"), "index")
                    index_cache[digest] = nested
                walk(nested, effective_ref, depth + 1)
            finally:
                active_indexes.remove(digest)

    walk(index, None, 0)
    return candidates


def _config_platform(config: dict) -> str | None:
    os_name, architecture = config.get("os"), config.get("architecture")
    variant = config.get("variant")
    if os_name is None and architecture is None and variant is None:
        return None
    if not isinstance(os_name, str) or not isinstance(architecture, str) or (variant is not None and not isinstance(variant, str)):
        raise IntegrityError("invalid_config_platform")
    return f"{os_name}/{architecture}" + (f"/{variant}" if variant else "")


def _read_manifest_and_config(layout: Path, descriptor: dict) -> tuple[dict, dict]:
    manifest = _load_json(read_descriptor(layout, descriptor, "manifest descriptor"), "manifest")
    if manifest.get("schemaVersion") != 2:
        raise IntegrityError("unsupported manifest schema")
    if "config" not in manifest or not isinstance(manifest.get("layers"), list):
        raise IntegrityError("invalid_manifest_structure")
    validate_descriptor(manifest["config"], "manifest.config")
    config = _load_json(read_descriptor(layout, manifest["config"], "manifest.config"), "config")
    return manifest, config


def _select_manifest_from_layout(layout: Path, index: dict, ref: str | None, requested_platform: str | None) -> tuple[dict, dict, dict, str | None]:
    candidates = _manifest_candidates(layout, index, ref)
    evaluated: list[tuple[dict, dict, dict, str | None]] = []
    for descriptor, _effective_ref in candidates:
        manifest, config = _read_manifest_and_config(layout, descriptor)
        descriptor_platform = _platform_string(descriptor)
        config_platform = _config_platform(config)
        if descriptor_platform and config_platform and descriptor_platform != config_platform:
            raise IntegrityError("platform_descriptor_config_mismatch")
        actual_platform = descriptor_platform or config_platform
        if requested_platform is None or actual_platform == requested_platform:
            evaluated.append((descriptor, manifest, config, actual_platform))
    if len(evaluated) != 1:
        available = [{"digest": item[0].get("digest"), "platform": item[3]} for item in evaluated]
        raise SelectionError(f"manifest selection is ambiguous or absent; matches={available}")
    return evaluated[0]


def safe_tar_path(name: str, *, allow_root: bool = True) -> str:
    if not name or "\x00" in name or name.startswith("/"):
        raise IntegrityError("unsafe_tar_path")
    # Check traversal in original spelling before collapsing harmless ./ and //.
    raw_parts = name.split("/")
    if ".." in raw_parts:
        raise IntegrityError("unsafe_tar_path")
    parts = [part for part in raw_parts if part not in ("", ".")]
    normalized = "/".join(parts)
    if not normalized and not allow_root:
        raise IntegrityError("unsafe_tar_path")
    return normalized


def _entry_type(member: tarfile.TarInfo) -> str:
    if member.isreg(): return "regular"
    if member.isdir(): return "dir"
    if member.issym(): return "symlink"
    if member.islnk(): return "hardlink"
    raise UnsupportedError(f"unsupported TAR entry type: {member.name}")


def _decode_layer(blob: bytes, media_type: str) -> bytes:
    """Compatibility helper for small direct tests only; production uses stream_layer."""
    media_type = _canonical_layer_media_type(media_type)
    if media_type == TAR:
        return blob
    if media_type == TAR_GZIP:
        try:
            return gzip.decompress(blob)
        except (OSError, EOFError) as exc:
            raise IntegrityError("invalid_or_truncated_gzip_layer") from exc
    raise UnsupportedError(f"unsupported layer media type: {media_type}")


def _canonical_layer_media_type(media_type: str) -> str:
    """Map Docker schema 2 layer media types to their equivalent OCI encodings."""
    if media_type == DOCKER_TAR:
        return TAR
    if media_type == DOCKER_TAR_GZIP:
        return TAR_GZIP
    return media_type


class _DigestReader(io.RawIOBase):
    def __init__(self, stream, limit: int = MAX_LAYER_UNCOMPRESSED):
        self.stream, self.digest, self.size, self.limit = stream, hashlib.sha256(), 0, limit

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        if data:
            self.size += len(data)
            if self.size > self.limit:
                raise IntegrityError("layer_uncompressed_size_limit")
            self.digest.update(data)
        return data

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

class _VerifiedBlobReader(io.RawIOBase):
    """Hash compressed bytes while gzip/TAR consumes this one opened blob."""
    def __init__(self, stream, descriptor: dict):
        self.stream = stream
        self.expected_digest = descriptor["digest"]
        self.expected_size = descriptor["size"]
        self.digest = hashlib.sha256()
        self.size = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        if data:
            self.size += len(data)
            self.digest.update(data)
        return data

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def verify(self) -> None:
        if self.size != self.expected_size:
            raise IntegrityError(f"descriptor_size_mismatch: {self.expected_digest}")
        if "sha256:" + self.digest.hexdigest() != self.expected_digest:
            raise IntegrityError(f"descriptor_digest_mismatch: {self.expected_digest}")


@contextmanager
def open_layer_stream(layout: Path, descriptor: dict):
    """Yield one-pass verified layer stream; digest covers consumed blob bytes."""
    descriptor = validate_descriptor(descriptor, "layer descriptor")
    media_type = _canonical_layer_media_type(descriptor["mediaType"])
    source = _open_blob(layout, descriptor["digest"])
    blob = _VerifiedBlobReader(source, descriptor)
    decoder = None
    def verify_compressed() -> None:
        # gzip can buffer compressed input. Drain source so digest includes every
        # byte from the opened descriptor, including data after TAR EOF.
        while blob.read(1024 * 1024):
            pass
        blob.verify()
    try:
        if media_type == TAR:
            decoder = blob
        elif media_type == TAR_GZIP:
            decoder = gzip.GzipFile(fileobj=blob, mode="rb")
        else:
            raise UnsupportedError(f"unsupported layer media type: {media_type}")
        reader = _DigestReader(decoder)
        # Consumers that catch a TAR/gzip parser error can still surface a
        # higher-priority descriptor mismatch from this exact opened stream.
        reader.verify_compressed = verify_compressed
        yield reader
        # Force gzip trailer validation and complete DiffID even when TAR ended early.
        while reader.read(1024 * 1024):
            pass
        verify_compressed()
    except (OSError, EOFError) as exc:
        # If a changed compressed blob also corrupts gzip, descriptor failure
        # is primary: do not let gzip parsing hide the wrong evidence bytes.
        try:
            verify_compressed()
        except IntegrityError:
            raise
        raise IntegrityError("invalid_or_truncated_gzip_layer") from exc
    finally:
        if decoder is not None and decoder is not blob:
            decoder.close()
        source.close()


def _load_json(data: bytes | str, label: str) -> dict:
    try:
        value = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IntegrityError(f"invalid_{label}_json") from exc
    if not isinstance(value, dict):
        raise IntegrityError(f"invalid_{label}_structure")
    return value

def _read_layout_metadata(layout: Path, name: str) -> bytes:
    """Read mandatory layout metadata once, refusing a metadata symlink."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(layout / name, flags)
    except OSError as exc:
        raise IntegrityError(f"unsafe or unreadable OCI metadata: {name}") from exc
    try:
        try:
            # Inspect opened inode, not a pathname. /proc fd access avoids a
            # second pathname lookup and remains compatible with Recover's
            # documented Linux/WSL support.
            metadata = os.stat(f"/proc/self/fd/{fd}")
        except OSError as exc:
            raise IntegrityError(f"cannot inspect OCI metadata: {name}") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise IntegrityError(f"unsafe OCI metadata type: {name}")
        data = bytearray()
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                data.extend(chunk)
                if len(data) > MAX_JSON_BLOB:
                    raise IntegrityError("json_blob_too_large")
        return bytes(data)
    except OSError as exc:
        raise IntegrityError(f"cannot read OCI metadata: {name}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def read_image(resolved: ResolvedOCI) -> tuple[ImagePlan, list[TarEntry]]:
    try:
        header = _load_json(_read_layout_metadata(resolved.layout, "oci-layout"), "oci_layout")
        index = _load_json(_read_layout_metadata(resolved.layout, "index.json"), "index")
    except IntegrityError as exc:
        if str(exc) in {"invalid_oci_layout_json", "invalid_index_json"}:
            # Keep specific parser context while preserving stable CLI wording.
            raise IntegrityError(f"invalid OCI layout JSON: {exc}") from exc
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise IntegrityError("invalid OCI layout JSON") from exc
    if header.get("imageLayoutVersion") not in SUPPORTED_LAYOUT_VERSIONS:
        raise IntegrityError("unsupported_image_layout_version")
    if index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
        raise IntegrityError("invalid OCI layout header or index")
    descriptor, manifest, config, selected_platform = _select_manifest_from_layout(
        resolved.layout, index, resolved.ref, resolved.platform)
    rootfs = config.get("rootfs")
    if not isinstance(rootfs, dict):
        raise IntegrityError("invalid_config_rootfs")
    if rootfs.get("type") != "layers":
        raise IntegrityError("invalid_rootfs_type")
    layers = manifest["layers"]
    diff_ids = rootfs.get("diff_ids")
    if not isinstance(diff_ids, list) or any(not isinstance(item, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", item) for item in diff_ids):
        raise IntegrityError("invalid_rootfs_diff_ids")
    for layer_index, layer in enumerate(layers):
        validate_descriptor(layer, f"manifest.layers[{layer_index}]")
    if len(layers) != len(diff_ids):
        raise IntegrityError("diff_id_count_mismatch")
    info, entries = [], []
    for layer_index, layer in enumerate(layers):
        item = LayerInfo(layer_index, layer["digest"], layer["mediaType"], layer["size"], diff_ids[layer_index])
        info.append(item)
        try:
            with open_layer_stream(resolved.layout, layer) as raw:
                archive = tarfile.open(fileobj=raw, mode="r|")
                with archive:
                    seen_paths: set[str] = set()
                    for entry_index, member in enumerate(archive):
                        path = safe_tar_path(member.name)
                        tar_entry_type = _entry_type(member)
                        # OCI paths are unique within a changeset after canonicalization,
                        # including TAR's optional root-directory header.
                        if path in seen_paths:
                            raise IntegrityError(f"duplicate_tar_path: layer {layer_index}: {path or '.'}")
                        seen_paths.add(path)
                        # `./` is legal TAR notation for root; it has no FinalFS key.
                        if not path:
                            if tar_entry_type != "dir":
                                raise IntegrityError("unsafe_tar_path")
                            continue
                        name = PurePosixPath(path).name
                        if name.startswith(".wh."):
                            if tar_entry_type != "regular" or member.size != 0:
                                raise IntegrityError("invalid_whiteout_marker")
                            if name == ".wh.":
                                raise IntegrityError("invalid_whiteout_marker")
                            entry_type = "opaque" if name == ".wh..wh..opq" else "whiteout"
                        else:
                            entry_type = tar_entry_type
                        stream = archive.extractfile(member) if tar_entry_type == "regular" else None
                        content_sha = None
                        if stream is not None:
                            digest = hashlib.sha256()
                            for chunk in iter(lambda: stream.read(65536), b""):
                                digest.update(chunk)
                            content_sha = "sha256:" + digest.hexdigest()
                        target = safe_tar_path(member.linkname, allow_root=False) if tar_entry_type == "hardlink" else (member.linkname or None)
                        entries.append(TarEntry(layer_index, entry_index, path, entry_type, member.size, target, content_sha, layer["digest"], tar_entry_type))
            if "sha256:" + raw.digest.hexdigest() != diff_ids[layer_index]:
                raise IntegrityError(f"diff_id_mismatch: layer {layer_index}")
        except (tarfile.TarError, OSError, EOFError) as exc:
            # Prefer mismatch of exact compressed source bytes over a parser
            # error caused by those bytes.
            try:
                raw.verify_compressed()
            except IntegrityError:
                raise
            raise IntegrityError(f"invalid TAR layer {layer_index}") from exc
    return ImagePlan(resolved.layout, descriptor["digest"], selected_platform, info), entries
