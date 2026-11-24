from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath

from .errors import UnsupportedError
from .models import FSNode, FileVersion, RetireEvent, TarEntry


class _PathIndex:
    """Ordered parent-to-child index paired with FinalFS path map."""
    def __init__(self, state: dict[str, FSNode]) -> None:
        self.state = state
        self.children: dict[str, dict[str, None]] = defaultdict(dict)

    def add(self, path: str, node: FSNode) -> None:
        self.state[path] = node
        self.children[_parent(path)][path] = None
        self.children.setdefault(path, {})

    def remove(self, path: str) -> FSNode:
        node = self.state.pop(path)
        self.children[_parent(path)].pop(path, None)
        self.children.pop(path, None)
        return node

    def descendants(self, path: str, include_self: bool = True) -> list[str]:
        roots = list(self.children.get(path, {})) if path else list(self.children.get("", {}))
        found: list[str] = []
        stack = list(reversed(roots))
        while stack:
            current = stack.pop()
            found.append(current)
            stack.extend(reversed(list(self.children.get(current, {}))))
        if include_self and path and path in self.state:
            return [path] + found
        return found


def _parent(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent


def _marker(entry: TarEntry) -> str | None:
    name = PurePosixPath(entry.path).name
    if entry.entry_type in {"whiteout", "opaque"}:
        return entry.entry_type
    # Compatibility for direct unit construction; OCI reader validates real markers.
    if entry.entry_type == "regular" and name.startswith(".wh."):
        return "opaque" if name == ".wh..wh..opq" else "whiteout"
    return None


def _retire(node: FSNode, reason: str, layer: int, cause: str, events: dict[str, RetireEvent]) -> None:
    # An alias refers to a payload version but cannot retire its source path.
    if node.owns_payload and node.active_version_id:
        events[node.active_version_id] = RetireEvent(node.active_version_id, reason, layer, cause)


def _ensure_parents(state: dict[str, FSNode], index: _PathIndex, path: str, layer: int) -> None:
    parts = PurePosixPath(path).parts[:-1]
    current = ""
    for part in parts:
        current = part if not current else f"{current}/{part}"
        node = state.get(current)
        if node is None:
            # TAR commonly omits explicit directory headers. Model them explicitly.
            index.add(current, FSNode("dir", layer))
        elif node.entry_type != "dir":
            raise UnsupportedError(f"non-directory ancestor for {path}: {current}")


def _validate_marker_parent(state: dict[str, FSNode], marker_path: str) -> None:
    """Whiteouts cannot live beneath an inherited file or symlink."""
    parent = _parent(marker_path)
    current = ""
    for part in PurePosixPath(parent).parts:
        current = part if not current else f"{current}/{part}"
        node = state.get(current)
        if node is not None and node.entry_type != "dir":
            raise UnsupportedError(f"non-directory ancestor for whiteout: {current}")


def reconstruct(entries: list[TarEntry], manifest_digest: str) -> tuple[dict[str, FSNode], list[FileVersion], dict[str, RetireEvent]]:
    state: dict[str, FSNode] = {}
    index = _PathIndex(state)
    versions: list[FileVersion] = []
    events: dict[str, RetireEvent] = {}
    by_layer: dict[int, list[TarEntry]] = defaultdict(list)
    for entry in entries:
        by_layer[entry.layer_index].append(entry)
    for layer, layer_entries in sorted(by_layer.items()):
        # Phase A only sees inherited state: all current-layer ordinary entries wait for phase B.
        for entry in layer_entries:
            parent, name = _parent(entry.path), PurePosixPath(entry.path).name
            marker = _marker(entry)
            if not marker:
                continue
            _validate_marker_parent(state, entry.path)
            if marker == "opaque":
                for victim in reversed(index.descendants(parent, include_self=False)):
                    node = index.remove(victim)
                    _retire(node, "OPAQUE_HIDDEN", layer, parent, events)
            else:
                target = str(PurePosixPath(parent) / name[4:])
                for victim in reversed(index.descendants(target)):
                    node = index.remove(victim)
                    _retire(node, "DELETED", layer, target, events)
        for entry in layer_entries:
            if _marker(entry):
                continue
            _ensure_parents(state, index, entry.path, layer)
            existing = state.get(entry.path)
            # OCI: directory over directory updates directory attributes, retains children.
            victims = [] if entry.entry_type == "dir" and existing and existing.entry_type == "dir" else index.descendants(entry.path)
            for victim in reversed(victims):
                node = index.remove(victim)
                _retire(node, "OVERWRITTEN" if victim == entry.path else "ANCESTOR_REPLACED", layer, entry.path, events)
            if entry.entry_type == "regular":
                version_id = f"L{layer + 1:02}:E{entry.entry_index + 1:03}"
                version = FileVersion(version_id, entry.path, layer, entry.entry_index, entry.blob_digest, entry.size, entry.content_sha256 or "")
                versions.append(version)
                index.add(entry.path, FSNode(
                    entry_type="regular", layer_index=layer,
                    active_version_id=version_id, size=entry.size,
                    content_sha256=entry.content_sha256,
                    content_version_id=version_id, tar_entry_type="regular",
                    inode_key=version_id, owns_payload=True,
                ))
            elif entry.entry_type == "hardlink":
                target = state.get(entry.link_target or "")
                if not target or target.entry_type != "regular" or not target.content_version_id:
                    raise UnsupportedError(f"hardlink target not current file payload: {entry.path}")
                # TAR hardlink has no payload/version. FinalFS has a regular inode alias.
                index.add(entry.path, FSNode(
                    entry_type="regular", layer_index=layer, size=target.size,
                    content_sha256=target.content_sha256, link_target=entry.link_target,
                    content_version_id=target.content_version_id,
                    tar_entry_type="hardlink", inode_key=target.inode_key or target.content_version_id,
                    owns_payload=False,
                ))
            else:
                index.add(entry.path, FSNode(entry.entry_type, layer, link_target=entry.link_target, tar_entry_type=entry.tar_entry_type or entry.entry_type))
    return state, versions, events
