from __future__ import annotations

import shutil
import subprocess
import tempfile
import re
from pathlib import Path

from .errors import InputError
from .models import ResolvedOCI


_IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")


def parse_platform(platform: str | None) -> tuple[str, str, str | None] | None:
    if platform is None:
        return None
    parts = platform.split("/")
    if len(parts) not in (2, 3) or any(not part for part in parts):
        raise InputError("platform must be os/architecture[/variant]")
    return parts[0], parts[1], parts[2] if len(parts) == 3 else None


def _copy_with_skopeo(source_ref: str, source: str, ref: str | None, platform: str | None,
                      conversion: dict[str, str]) -> ResolvedOCI:
    """Convert one selected source to private OCI layout with standard policy."""
    requested = parse_platform(platform)
    skopeo = shutil.which("skopeo")
    if not skopeo:
        if conversion.get("source_type") == "docker-daemon":
            raise InputError("Skopeo is required to analyze a local Docker image")
        raise InputError("Skopeo is required for Docker archive or registry input")
    try:
        temp = tempfile.TemporaryDirectory(prefix="oci-analyzer-")
    except OSError as exc:
        raise InputError(f"cannot create Skopeo conversion directory: {exc.strerror or exc}") from exc
    destination = Path(temp.name) / "layout"
    command = [skopeo]
    if requested:
        command.extend(["--override-os", requested[0], "--override-arch", requested[1]])
        if requested[2]:
            command.extend(["--override-variant", requested[2]])
    # Policy: conversion is single-platform. Preserve a multi-platform index only
    # for native OCI Layout input, where no conversion is needed.
    command.extend(["copy", source_ref, f"oci:{destination}:converted"])
    try:
        subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=300)
    except subprocess.TimeoutExpired as exc:
        temp.cleanup()
        raise InputError("Skopeo conversion timed out") from exc
    except subprocess.CalledProcessError as exc:
        temp.cleanup()
        detail = (exc.stderr or "").strip()
        message = "Failed to copy Docker image from Docker Engine" if conversion.get("source_type") == "docker-daemon" else "Skopeo conversion failed"
        raise InputError(f"{message}: {detail}" if detail else message) from exc
    except OSError as exc:
        temp.cleanup()
        raise InputError(f"Skopeo conversion could not start: {exc.strerror or exc}") from exc
    conversion = {**conversion, "tool": "skopeo", "source": source_ref, "policy": "single-platform"}
    return ResolvedOCI(destination, source, ref, platform, conversion, temp)


def resolve_docker_image(image: str, platform: str | None = None,
                         expected_image_id: str | None = None) -> ResolvedOCI:
    """Pin existing Docker Engine image ID then copy it through docker-daemon."""
    if not image:
        raise InputError("Docker image reference is required")
    if expected_image_id is not None and not _IMAGE_ID.fullmatch(expected_image_id):
        raise InputError("expected Docker image ID is invalid")
    docker = shutil.which("docker")
    if not docker:
        raise InputError("Docker CLI was not found")
    command = [docker, "image", "inspect", "--format", "{{.Id}}", image]
    try:
        inspected = subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=30)
    except subprocess.TimeoutExpired as exc:
        raise InputError("Docker image inspect timed out") from exc
    except OSError as exc:
        raise InputError(f"Docker inspect could not start: {exc.strerror or exc}") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip().lower()
        if "cannot connect" in detail or "is the docker daemon running" in detail:
            raise InputError("Cannot connect to Docker Engine") from exc
        if "no such image" in detail or "not found" in detail:
            raise InputError(f"Docker image not found locally: {image}") from exc
        raise InputError(f"Docker image inspect failed: {(exc.stderr or '').strip()}") from exc
    image_id = inspected.stdout.strip()
    if not _IMAGE_ID.fullmatch(image_id):
        raise InputError("Docker image inspect returned invalid image ID")
    if expected_image_id is not None and image_id != expected_image_id:
        raise InputError("Docker image ID does not match the expected image ID")
    return _copy_with_skopeo(f"docker-daemon:{image_id}", image, None, platform,
                             {"source_type": "docker-daemon", "image_reference": image,
                              "image_id": image_id})


def resolve_input(source: str, ref: str | None = None, platform: str | None = None) -> ResolvedOCI:
    parse_platform(platform)
    path = Path(source)
    if path.is_dir():
        if not (path / "oci-layout").is_file() or not (path / "index.json").is_file() or not (path / "blobs").is_dir():
            raise InputError(f"not an OCI Image Layout: {path}")
        return ResolvedOCI(path.resolve(), source, ref, platform)
    registry_reference = not path.exists() and not source.startswith((".", "/"))
    if path.is_file() or registry_reference or "://" in source or source.startswith("docker://"):
        source_ref = f"docker-archive:{path}" if path.is_file() else (source if "://" in source else f"docker://{source}")
        return _copy_with_skopeo(source_ref, source, "converted", platform, {})
    raise InputError(f"input does not exist: {source}")
