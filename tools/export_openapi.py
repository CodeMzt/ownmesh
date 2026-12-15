"""Generate or verify the five control-plane API snapshots without starting services."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
sys.path.insert(0, str(ROOT / "services" / "control-plane"))


def main() -> int:
    from app.openapi import SURFACES, export

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="fail on drift without writing files"
    )
    args = parser.parse_args()
    codes = json.loads(
        (CONTRACTS / "protocol/errors.json").read_text(encoding="utf-8")
    )["codes"]
    version = json.loads((CONTRACTS / "version.json").read_text(encoding="utf-8"))[
        "version"
    ]
    stale = False
    for surface in SURFACES:
        filename = "openapi.json" if surface == "admin" else f"openapi.{surface}.json"
        path = CONTRACTS / "api" / filename
        doc = export(surface, codes)
        if doc["info"]["version"] != version:
            raise ValueError("API version differs from contracts/version.json")
        text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"Stale or missing {filename}", file=sys.stderr)
                stale = True
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
        operations = [
            op for methods in doc["paths"].values() for op in methods.values()
        ]
        modeled = sum(op["x-ownmesh-coverage"] == "modeled" for op in operations)
        print(f"{filename} {modeled}/{len(operations)} operations modeled")
    return int(stale)


if __name__ == "__main__":
    sys.exit(main())
