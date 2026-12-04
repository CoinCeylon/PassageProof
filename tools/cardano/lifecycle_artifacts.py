"""Derive the Phase 3 candidate scripts with explicit parameters, without signing or submitting."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
from pilot_artifacts import (PROJECT, ROOT, VERSION, BUILD, TEMPLATES, check, digest,
    run, entry, checked_script, verify_applied, asset_name, source_inventory)

TEMPLATES.update({
    "lifecycle_registry_state": TEMPLATES["registry_state"],
    "lifecycle_document_state": TEMPLATES["document_state"],
})

def derive(aiken, out, deployment, governance, registry_seed, document_seed):
    aiken = str(Path(shutil.which(aiken) or aiken).resolve(strict=True))
    check(run(aiken, "--version") == VERSION, "Use pinned Aiken")
    check(len(deployment) == 32 and len(governance) == 28, "Invalid parameters")
    check(registry_seed != document_seed, "Seeds must be distinct")
    with tempfile.TemporaryDirectory(prefix="pp-lifecycle-") as folder:
        scratch = Path(folder)
        blueprint = scratch / "plutus.json"
        run(aiken, *BUILD, "--out", blueprint)
        raw = blueprint.read_bytes()
        parsed = json.loads(raw)
        check(parsed["preamble"]["plutusVersion"] == "v3", "Expected Plutus V3")
        selected = ("lifecycle_registry_state", "registry_bootstrap", "lifecycle_document_state", "document_mint")
        for name in selected:
            purpose, labels = TEMPLATES[name]
            desc = entry(parsed, name, purpose)
            checked_script(desc)
            check(tuple(x["title"] for x in desc["parameters"]) == labels, "ABI mismatch")
        base = (deployment, 1, governance)
        registry = verify_applied(aiken, selected[0], base, blueprint, scratch)
        rh = bytes.fromhex(registry["scriptHash"])
        mint = verify_applied(aiken, selected[1], (registry_seed, rh, *base), blueprint, scratch)
        mint["assetName"] = asset_name("registry-id", registry_seed)
        asset = (bytes.fromhex(mint["policyId"]), bytes.fromhex(mint["assetName"]))
        doc = verify_applied(aiken, selected[2], (asset, rh, *base), blueprint, scratch)
        dm = verify_applied(aiken, selected[3], (document_seed, bytes.fromhex(doc["scriptHash"]), asset, rh, deployment, 1), blueprint, scratch)
        dm["assetName"] = asset_name("doc-id", document_seed)
        old = verify_applied(aiken, "registry_state", base, blueprint, scratch)
        check(old["scriptHash"] != registry["scriptHash"], "Lifecycle registry must differ from pilot")
        old_doc = verify_applied(aiken, "document_state", (asset, rh, *base), blueprint, scratch)
        check(old_doc["scriptHash"] != doc["scriptHash"], "Lifecycle document must differ from pilot")
        inventory = source_inventory()
        out.mkdir(parents=True, exist_ok=True)
        (out / "plutus-templates.json").write_bytes(raw)
        report = {
            "scope": "SYNTHETIC_LOCAL_ARTIFACTS_NOT_DEPLOYED", "networkMagic": 1,
            "deploymentId": deployment.hex(), "governancePaymentKeyHash": governance.hex(),
            "registrySeed": f"{registry_seed[0].hex()}#{registry_seed[1]}",
            "documentSeed": f"{document_seed[0].hex()}#{document_seed[1]}",
            "aikenVersion": VERSION, "compilerSha256": digest(Path(aiken).read_bytes()),
            "blueprintSha256": digest(raw), "sourceInventory": inventory,
            "instances": [registry, mint, doc, dm],
            "pilotRegistryHashForSameParameters": old["scriptHash"],
            "pilotDocumentHashForSameParameters": old_doc["scriptHash"],
            "checks": ["Aiken/Python script hashes, policy IDs and addresses agree", "ABI order verified", "new lifecycle spend hashes distinct from pilot"],
        }
        (out / "lifecycle-artifacts.json").write_text(json.dumps(report, indent=2) + "\n")
        for v in report["instances"]:
            print(v["template"], v["scriptHash"], v["scriptBytes"], "bytes")
        print("SYNTHETIC ONLY: no deployment, signing or broadcast")

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aiken", default="aiken")
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    # Public deterministic fixture parameters; never represent these seeds or keys as live.
    derive(args.aiken, args.out.resolve(), bytes.fromhex("42"*32), bytes.fromhex("41"*28),
           (bytes.fromhex("52"*32), 0), (bytes.fromhex("53"*32), 0))
