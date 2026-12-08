#!/usr/bin/env python3
"""
Validate every shipped PeripheralLink profile and device-definition JSON file
against the unmodified Draft 2020-12 JSON Schemas in schemas/.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


def validate_file(validator, data_path: pathlib.Path) -> int:
    data = json.loads(data_path.read_text(encoding="utf-8"))
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        print(f"FAIL {data_path}: {len(errors)} schema violation(s)")
        for err in errors:
            loc = "/".join(str(p) for p in err.path) or "<root>"
            print(f"  [{loc}] {err.message}")
        return len(errors)
    print(f"PASS {data_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate PeripheralLink profiles and device models against Draft 2020-12 schemas.")
    parser.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parent.parent))
    args = parser.parse_args()

    try:
        import jsonschema
    except ImportError:
        print("ERROR: Python package 'jsonschema' is required for Draft 2020-12 schema validation.", file=sys.stderr)
        return 2

    root = pathlib.Path(args.repo_root).resolve()
    profile_schema_path = root / "schemas" / "device-profile.schema.json"
    def_schema_path = root / "schemas" / "device-definition.schema.json"

    profile_schema = json.loads(profile_schema_path.read_text(encoding="utf-8"))
    def_schema = json.loads(def_schema_path.read_text(encoding="utf-8"))

    jsonschema.Draft202012Validator.check_schema(profile_schema)
    jsonschema.Draft202012Validator.check_schema(def_schema)

    profile_validator = jsonschema.Draft202012Validator(profile_schema)
    def_validator = jsonschema.Draft202012Validator(def_schema)

    total_errors = 0
    profile_files = sorted((root / "profiles").glob("*.json"))
    if not profile_files:
        print("FAIL: no profile JSON files found under profiles/", file=sys.stderr)
        return 1
    for p in profile_files:
        total_errors += validate_file(profile_validator, p)

    ref_model = root / "models" / "reference-label-printer.json"
    if not ref_model.exists():
        print(f"FAIL: missing {ref_model}", file=sys.stderr)
        return 1
    total_errors += validate_file(def_validator, ref_model)

    if total_errors > 0:
        print(f"Schema validation FAILED with {total_errors} total error(s).", file=sys.stderr)
        return 1
    print(f"Schema validation PASSED ({len(profile_files)} profiles + 1 device definition).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
