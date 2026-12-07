"""Command-line interface for platform-neutral GTA VI save evidence, decryption, and comparison."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    Policy,
    PrepError,
    build_inventory,
    compare_inventories,
    create_evidence_zip,
    read_manifest,
    validate_output_path,
    verify_inventory,
    write_json,
)
from .save_codec import (
    compare_jsav_files,
    decrypt_path,
    inspect_path,
    load_key_material,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gta6-prep",
        description="Inventory, verify, pack, inspect, decrypt (user-supplied key), and compare GTA VI saves.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inventory = sub.add_parser("inventory", help="Create a SHA-256 evidence manifest")
    inventory.add_argument("--root", type=Path, required=True, help="Evidence directory")
    inventory.add_argument("--label", required=True, help="For example xbox-1.0.2.1 or official-pc-build")
    inventory.add_argument("--output", type=Path, required=True, help="Output JSON manifest outside --root")
    inventory.add_argument("--max-file-mib", type=int, default=256)
    inventory.add_argument("--metadata", type=Path, help="Optional JSON object with provenance metadata")

    verify = sub.add_parser("verify", help="Verify a directory against a manifest")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--output", type=Path, help="Optional JSON report outside --root")

    pack = sub.add_parser("pack", help="Create a verified ZIP evidence pack")
    pack.add_argument("--manifest", type=Path, required=True)
    pack.add_argument("--root", type=Path, required=True)
    pack.add_argument("--output", type=Path, required=True, help="Output ZIP archive outside --root")

    compare = sub.add_parser("compare", help="Compare Xbox and official-PC manifests")
    compare.add_argument("--xbox", type=Path, required=True)
    compare.add_argument("--pc", type=Path, required=True)
    compare.add_argument("--output", type=Path, required=True)

    inspect_cmd = sub.add_parser(
        "inspect",
        help="Inspect ASAV headers, Save Game Header 296B pairing, or decrypted JSAV files without keys",
    )
    inspect_cmd.add_argument("--input", type=Path, required=True, help="Save file or exported save directory")
    inspect_cmd.add_argument("--output", type=Path, help="Optional JSON inspection report outside --input")

    decrypt_cmd = sub.add_parser(
        "decrypt",
        help="Decrypt ASAV v1/v2 story save(s) into JSAV v3 using a user-supplied key file",
    )
    decrypt_cmd.add_argument("--input", type=Path, required=True, help="ASAV file or exported save directory")
    decrypt_cmd.add_argument("--output", type=Path, required=True, help="Output JSAV file or directory outside --input")
    decrypt_cmd.add_argument(
        "--key-file",
        type=Path,
        help="User-supplied JSON or text file with 32-byte key and 16-byte counter (or set GTA6_PREP_KEY_FILE)",
    )
    decrypt_cmd.add_argument("--report", type=Path, help="Optional JSON decryption report path")

    jsav_diff = sub.add_parser(
        "jsav-diff",
        help="Compare two decrypted JSAV v3 saves by section hash and 35-item completion statistics",
    )
    jsav_diff.add_argument("--left", type=Path, required=True, help="Baseline JSAV file (e.g. Xbox)")
    jsav_diff.add_argument("--right", type=Path, required=True, help="Comparison JSAV file (e.g. official PC)")
    jsav_diff.add_argument("--output", type=Path, help="Optional JSON diff report path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "inventory":
            metadata = {}
            if args.metadata:
                metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
                if not isinstance(metadata, dict):
                    raise PrepError("Metadata file must contain a JSON object")
            inputs = (args.metadata,) if args.metadata else ()
            output = validate_output_path(args.output, evidence_root=args.root, inputs=inputs)
            manifest = build_inventory(
                args.root,
                args.label,
                policy=Policy(max_file_bytes=args.max_file_mib * 1024 * 1024),
                metadata=metadata,
            )
            write_json(output, manifest)
            result = {
                "ok": True,
                "manifest": str(output),
                "fileCount": manifest["fileCount"],
                "totalBytes": manifest["totalBytes"],
            }
        elif args.command == "verify":
            output = None
            if args.output:
                output = validate_output_path(args.output, evidence_root=args.root, inputs=(args.manifest,))
            manifest = read_manifest(args.manifest)
            result = verify_inventory(manifest, args.root)
            if output is not None:
                write_json(output, result)
        elif args.command == "pack":
            manifest = read_manifest(args.manifest)
            result = create_evidence_zip(manifest, args.root, args.output)
        elif args.command == "compare":
            output = validate_output_path(args.output, inputs=(args.xbox, args.pc))
            result = compare_inventories(read_manifest(args.xbox), read_manifest(args.pc))
            write_json(output, result)
        elif args.command == "inspect":
            output = None
            if args.output:
                evidence_root = args.input if args.input.is_dir() else None
                inputs = (args.input,) if args.input.is_file() else ()
                output = validate_output_path(args.output, evidence_root=evidence_root, inputs=inputs)
            result = inspect_path(args.input)
            if output is not None:
                write_json(output, result)
        elif args.command == "decrypt":
            keys = load_key_material(args.key_file)
            report_out = None
            if args.report:
                evidence_root = args.input if args.input.is_dir() else None
                inputs = tuple(p for p in (args.input, args.key_file) if p is not None and p.is_file())
                report_out = validate_output_path(args.report, evidence_root=evidence_root, inputs=inputs)
            result = decrypt_path(args.input, args.output, keys)
            if report_out is not None:
                write_json(report_out, result)
        elif args.command == "jsav-diff":
            output = None
            if args.output:
                output = validate_output_path(args.output, inputs=(args.left, args.right))
            result = compare_jsav_files(args.left, args.right)
            if output is not None:
                write_json(output, result)
        else:
            raise PrepError(f"Unknown command: {args.command}")
    except (PrepError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
