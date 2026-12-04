"""Independently check the pinned pilot bootstrap script application for public parameters."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from pilot_artifacts import ROOT, VERSION, asset_name, check, digest, run, verify_applied

PIN = "ba7893d056d40bf5718e4326d261af771669bc0dd1ce7b57709ec79cbc803cda"


def fixed_hex(raw, size):
    result = bytes.fromhex(raw)
    check(result.hex() == raw and len(result) == size, "Expected canonical fixed-width hex")
    return result


def derive(aiken, deployment, governance, seed):
    executable = str(Path(shutil.which(aiken) or aiken).resolve(strict=True))
    check(run(executable, "--version") == VERSION, "Use the pinned Aiken compiler")
    blueprint = ROOT / "evidence/p2.1/plutus-templates.json"
    check(digest(blueprint.read_bytes()) == PIN, "Unexpected pilot blueprint digest")
    root = fixed_hex(deployment, 32), 1, fixed_hex(governance, 28)
    tx, at = seed.split("#")
    index = int(at)
    check(str(index) == at and 0 <= index <= 0xffffffff, "Invalid seed output index")
    reference = fixed_hex(tx, 32), index
    with tempfile.TemporaryDirectory(prefix="passageproof-bootstrap-") as tmp:
        scratch = Path(tmp)
        registry = verify_applied(executable, "registry_state", root, blueprint, scratch)
        registry_hash = bytes.fromhex(registry["scriptHash"])
        mint = verify_applied(executable, "registry_bootstrap", (reference, registry_hash, *root), blueprint, scratch)
        return {"registry": registry, "mint": mint, "assetName": asset_name("registry-id", reference)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aiken", default="aiken")
    parser.add_argument("--deployment", required=True)
    parser.add_argument("--governance", required=True)
    parser.add_argument("--seed", required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.aiken, args.deployment, args.governance, args.seed)))
