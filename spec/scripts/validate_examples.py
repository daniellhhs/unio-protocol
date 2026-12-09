# SPDX-License-Identifier: Apache-2.0
"""Validates spec/examples/v0.1 against the v0.1 schemas.

Files in examples/ must validate; files in examples/invalid/ must be rejected.
Run from the repository root: python3 spec/scripts/validate_examples.py
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

SPEC = Path(__file__).resolve().parent.parent
SCHEMAS = SPEC / "schemas" / "v0.1"
EXAMPLES = SPEC / "examples" / "v0.1"


def validator_for(example: Path) -> Draft202012Validator:
    schema_name = example.name.split(".")[0] + ".schema.json"
    schema = json.loads((SCHEMAS / schema_name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def main() -> int:
    failures = []
    for example in sorted(EXAMPLES.glob("*.json")):
        errors = list(validator_for(example).iter_errors(json.loads(example.read_text(encoding="utf-8"))))
        if errors:
            failures.append(f"{example.name} should be valid: {errors[0].message}")
    for example in sorted((EXAMPLES / "invalid").glob("*.json")):
        if validator_for(example).is_valid(json.loads(example.read_text(encoding="utf-8"))):
            failures.append(f"invalid/{example.name} should be rejected")
    for failure in failures:
        print("FAIL", failure)
    print(f"{'FAILED' if failures else 'OK'}: schemas and examples checked")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
