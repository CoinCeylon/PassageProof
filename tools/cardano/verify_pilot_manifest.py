"""Read-only independent Aiken application check for the four first-pilot scripts."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from pilot_artifacts import ROOT, VERSION, check, digest, run, verify_applied

PIN = "eef52c2db4bbb331815e655e173d9771982203ae4c6f59d7f89864e52faf85ae"

def parameter(record):
    value = record["value"]
    kind = record["type"]
    if kind == "assetId":
        return bytes.fromhex(value["policyId"]), bytes.fromhex(value["assetName"])
    if kind == "outputReference":
        return bytes.fromhex(value["transactionId"]), int(value["outputIndex"])
    if kind == "u32":
        return int(value)
    return bytes.fromhex(value)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("aiken", type=Path)
    args = parser.parse_args()
    aiken = args.aiken.resolve(strict=True)
    check(run(aiken, "--version") == VERSION, "Use the pinned Aiken compiler")
    raw = args.manifest.read_bytes()
    check(digest(raw) == PIN, "Unexpected pilot manifest digest")
    manifest = json.loads(raw)
    blueprint = ROOT / "evidence/p2.1/plutus-templates.json"
    check(blueprint.read_bytes().hex() == manifest["blueprint"]["bytesHex"], "Pinned blueprint mismatch")
    hashes = {}
    with TemporaryDirectory() as temp:
        for instance in manifest["instances"]:
            name = instance["template"]
            applied = verify_applied(aiken, name, tuple(map(parameter, instance["parameters"])), blueprint, Path(temp))
            check(applied["scriptHash"] == instance["scriptHash"] and
                  applied["appliedScriptCborHex"] == instance["appliedScript"]["bytesHex"], "Applied script mismatch")
            check([p["dataCbor"] for p in applied["parameters"]] == [p["dataCbor"] for p in instance["parameters"]],
                  "Applied parameter encoding mismatch")
            if "address" in applied:
                check(applied["address"] == instance["address"], "Applied address mismatch")
            hashes[name] = applied["scriptHash"]
    print(json.dumps({"result": "PASS", "manifestSha256": PIN, "appliedScriptHashes": hashes}, indent=2))

if __name__ == "__main__":
    main()
