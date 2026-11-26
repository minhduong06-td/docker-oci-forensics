from __future__ import annotations

import argparse
import sys

from .errors import AnalyzerError, InputError
from .filesystem import reconstruct
from .input_adapter import resolve_docker_image, resolve_input
from .oci_reader import read_image
from .models import AnalysisResult
from .recover import recover
from .reporting import report_dict, write_report
from .residual import find_residuals


def analyze(source: str | None = None, ref: str | None = None, platform: str | None = None,
            image: str | None = None, expected_image_id: str | None = None) -> AnalysisResult:
    if (source is None) == (image is None):
        raise InputError("provide exactly one input path/reference or --image")
    if image is not None and ref is not None:
        raise InputError("--image cannot be combined with --ref")
    resolved = resolve_docker_image(image, platform, expected_image_id) if image is not None else resolve_input(source, ref, platform)
    try:
        plan, entries = read_image(resolved)
        final_fs, versions, events = reconstruct(entries, plan.manifest_digest)
        metadata = None
        if resolved.conversion and resolved.conversion.get("source_type") == "docker-daemon":
            metadata = {key: resolved.conversion[key] for key in ("source_type", "image_reference", "image_id")}
        return AnalysisResult(plan, entries, final_fs, versions, events,
                              find_residuals(final_fs, versions, events), source_metadata=metadata,
                              temporary_dir=resolved.temporary_dir)
    except BaseException:
        if resolved.temporary_dir is not None:
            resolved.temporary_dir.cleanup()
        raise


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="oci-analyzer")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in (commands.add_parser("analyze"), commands.add_parser("recover")):
        command.add_argument("input", nargs="?", help="OCI layout, Docker archive, or registry reference")
        command.add_argument("--image", help="existing Docker Engine image name or ID")
        command.add_argument("--ref", help="OCI reference; incompatible with --image")
        command.add_argument("--platform")
    commands.choices["analyze"].add_argument("--json")
    commands.choices["recover"].add_argument("--version-id", required=True)
    commands.choices["recover"].add_argument("--output", required=True)
    commands.choices["recover"].add_argument("--overwrite", action="store_true")
    commands.choices["recover"].add_argument("--expected-image-id", help="require this Docker image ID with --image")
    args = parser.parse_args(argv)
    if bool(args.input) == bool(args.image):
        parser.error("provide exactly one positional input or --image")
    if args.image and args.ref:
        parser.error("--image cannot be combined with --ref")
    if getattr(args, "expected_image_id", None) and not args.image:
        parser.error("--expected-image-id requires --image")
    result = None
    try:
        result = analyze(args.input, args.ref, args.platform, args.image, getattr(args, "expected_image_id", None))
        if args.command == "analyze":
            if args.json: write_report(result, args.json)
            report = report_dict(result)
            print(f"{report['status']} manifest={report['manifest_digest']} layers={report['layers']} entries={report['tar_entries']} versions={report['regular_versions']} residuals={report['residual_count']}")
            for item in report["findings"]:
                print(f"{item['version_id']} {item['retirement_reason']} {item['original_path']} {item['content_sha256']}")
        else:
            print(recover(result, args.version_id, args.output, args.overwrite))
    except AnalyzerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
    finally:
        if result is not None:
            result.cleanup()
