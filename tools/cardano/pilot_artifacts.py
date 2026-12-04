"""Build and independently verify parameterized Plutus V3 pilot artifacts without a provider."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "contracts/cardano"
VERSION = "aiken v1.1.24+bacbeb3"
BUILD = ["build", "--deny", "--trace-level", "silent"]
TEMPLATES = {
    "registry_state": ("spend", ("deployment_id", "network_magic", "governance_payment_key_hash")),
    "registry_bootstrap": ("mint", ("seed", "registry_validator_hash", "deployment_id", "network_magic",
                                     "governance_payment_key_hash")),
    "document_state": ("spend", ("registry_asset", "registry_validator_hash", "deployment_id",
                                  "network_magic", "governance_payment_key_hash")),
    "document_mint": ("mint", ("seed", "document_validator_hash", "registry_asset",
                               "registry_validator_hash", "deployment_id", "network_magic")),
}


def check(condition, label):
    if not condition:
        raise ValueError(label)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def cbor_head(kind, value):
    if value < 24:
        return bytes([kind | value])
    for suffix, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (width * 8):
            return bytes([kind | suffix]) + value.to_bytes(width, "big")
    raise ValueError("unsigned parameter exceeds the CBOR range")


def cbor(value):
    if isinstance(value, int) and 0 <= value <= 0xffffffff:
        return cbor_head(0, value)
    if isinstance(value, bytes):
        return cbor_head(0x40, len(value)) + value
    if isinstance(value, tuple) and len(value) == 2:
        return bytes.fromhex("d8799f") + cbor(value[0]) + cbor(value[1]) + b"\xff"
    raise ValueError("Unsupported pilot parameter")


def flat_payload(script):
    first = script[0]
    info = first & 31
    check(first >> 5 == 2 and info <= 26, "Expected one CBOR byte string")
    width = 0 if info < 24 else (1, 2, 4)[info - 24]
    length = info if not width else int.from_bytes(script[1:1 + width], "big")
    payload = script[1 + width:]
    check(length == len(payload) and script == cbor(payload), "Invalid or nonminimal CBOR wrapper")
    check(payload[:3] == b"\x01\x01\x00", "Expected Flat UPLC 1.1.0 header")
    return payload


def v3_hash(script):
    # Cardano hashes the ledger script bytes with the Plutus V3 discriminator.
    return hashlib.blake2b(b"\x03" + script, digest_size=28).hexdigest()


def enterprise_testnet_address(script_hash):
    # CIP-19 header type 7 (enterprise script), address network tag 0 (testnet).
    return testnet_address(b"\x70" + bytes.fromhex(script_hash))


def testnet_address(payload):
    bit_count = len(payload) * 8
    padded_bits = (bit_count + 4) // 5 * 5
    bits = int.from_bytes(payload, "big") << (padded_bits - bit_count)
    data = [(bits >> i) & 31 for i in range(padded_bits - 5, -1, -5)]
    hrp = "addr_test"
    generators = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    prefix = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    checksum = 1
    for word in prefix + data + [0] * 6:
        top = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ word
        for index, generator in enumerate(generators):
            if (top >> index) & 1:
                checksum ^= generator
    checksum ^= 1
    chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    return hrp + "1" + "".join(chars[i] for i in data + [(checksum >> j) & 31 for j in range(25, -1, -5)])


def asset_name(domain, seed):
    return digest(f"PassageProof:{domain}:v1\0".encode() + seed[0] + seed[1].to_bytes(4, "big"))


def run(aiken, *args):
    result = subprocess.run([aiken, *map(str, args)], cwd=PROJECT, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"Aiken command failed: {args[0]} ({result.returncode})\n{result.stderr}")
    return result.stdout.strip()


def entry(blueprint, name, purpose):
    title = f"{name}.{name}.{purpose}"
    found = [v for v in blueprint["validators"] if v["title"] == title]
    check(len(found) == 1, f"Missing or duplicate blueprint entry {title}")
    return found[0]


def checked_script(descriptor):
    script = bytes.fromhex(descriptor["compiledCode"])
    flat = flat_payload(script)
    checked_hash = v3_hash(script)
    check(descriptor["hash"] == checked_hash, f"Independent hash mismatch for {descriptor['title']}")
    return script, flat, checked_hash


def verify_applied(aiken, template, params, blueprint_path, scratch):
    purpose, labels = TEMPLATES[template]
    check(len(params) == len(labels), f"Unexpected parameter count for {template}")
    selector = ["-m", template, "-v", template]
    current = blueprint_path
    for i, value in enumerate(params):
        target = scratch / f"{template}-{i}.json"
        run(aiken, "blueprint", "apply", cbor(value).hex(), *selector, "-i", current, "-o", target)
        current = target
    descriptor = entry(json.loads(current.read_bytes()), template, purpose)
    script, flat, script_hash = checked_script(descriptor)
    check(not descriptor.get("parameters"), f"Unapplied parameters for {template}")
    check(run(aiken, "blueprint", "hash", *selector, "-i", current) == script_hash, f"Aiken hash mismatch for {template}")
    result = {
        "template": template, "purpose": purpose, "scriptHash": script_hash,
        "parameters": [{"name": label, "dataCbor": cbor(value).hex()} for label, value in zip(labels, params, strict=True)],
        "serialization": "cbor", "appliedScriptCborHex": script.hex(), "scriptSha256": digest(script),
        "scriptBytes": len(script), "flatBytes": len(flat),
    }
    if purpose == "mint":
        check(run(aiken, "blueprint", "policy", *selector, "-i", current) == script_hash, f"Aiken policy mismatch for {template}")
        result["policyId"] = script_hash
    else:
        address = enterprise_testnet_address(script_hash)
        check(run(aiken, "blueprint", "address", *selector, "-i", current) == address, f"Aiken address mismatch for {template}")
        result["address"] = address
    return result


def source_inventory():
    paths = [PROJECT / "aiken.toml", PROJECT / "aiken.lock",
             *list((PROJECT / "lib").rglob("*.ak")), *list((PROJECT / "validators").rglob("*.ak"))]
    return {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in sorted(paths)}


def build(aiken, out):
    compiler = Path(shutil.which(aiken) or aiken).resolve(strict=True)
    aiken = str(compiler)
    check(run(aiken, "--version") == VERSION, "Use the pinned Aiken compiler")
    with tempfile.TemporaryDirectory(prefix="passageproof-pilot-") as directory:
        scratch = Path(directory)
        blueprint_path = scratch / "plutus.json"
        run(aiken, *BUILD, "--out", blueprint_path)
        blueprint_bytes = blueprint_path.read_bytes()
        blueprint = json.loads(blueprint_bytes)
        check(blueprint["preamble"]["plutusVersion"] == "v3", "Expected Plutus V3 blueprint")
        templates = {}
        for template, (purpose, labels) in TEMPLATES.items():
            descriptor = entry(blueprint, template, purpose)
            script, flat, script_hash = checked_script(descriptor)
            check(tuple(p["title"] for p in descriptor["parameters"]) == labels, f"Parameter order mismatch for {template}")
            templates[template] = {"title": descriptor["title"], "scriptHash": script_hash,
                                   "scriptSha256": digest(script), "scriptBytes": len(script), "flatBytes": len(flat)}

        deployment = bytes.fromhex("12" * 32)
        governance = bytes.fromhex("41" * 28)
        registry_seed = bytes.fromhex("22" * 32), 0
        document_seed = bytes.fromhex("32" * 32), 0
        base = deployment, 1, governance
        reg = verify_applied(aiken, "registry_state", base, blueprint_path, scratch)
        reg_hash = bytes.fromhex(reg["scriptHash"])
        boot = verify_applied(aiken, "registry_bootstrap", (registry_seed, reg_hash, *base), blueprint_path, scratch)
        boot["assetName"] = asset_name("registry-id", registry_seed)
        registry_asset = bytes.fromhex(boot["policyId"]), bytes.fromhex(boot["assetName"])
        doc = verify_applied(aiken, "document_state", (registry_asset, reg_hash, *base), blueprint_path, scratch)
        doc_hash = bytes.fromhex(doc["scriptHash"])
        shared = (doc_hash, registry_asset, reg_hash, deployment, 1)
        issued = verify_applied(aiken, "document_mint", (document_seed, *shared), blueprint_path, scratch)
        issued["assetName"] = asset_name("doc-id", document_seed)
        other = verify_applied(aiken, "document_mint", ((document_seed[0], 1), *shared), blueprint_path, scratch)
        check(issued["policyId"] != other["policyId"], "Changing the seed must change the policy ID")
        check(issued["assetName"] != asset_name("doc-id", (document_seed[0], 1)), "Changing the seed must change the asset name")

    files = source_inventory()
    tree = "".join(f"{path} {sha}\n" for path, sha in files.items()).encode()
    evidence = {
        "schemaVersion": "1", "scope": "synthetic-local-pilot-artifacts", "network": "preprod",
        "addressNetworkTag": 0, "networkMagic": 1, "plutusLanguageTag": 3,
        "aikenVersion": VERSION, "compilerSha256": digest(compiler.read_bytes()), "buildArguments": BUILD,
        "blueprintSha256": digest(blueprint_bytes), "contractSourceInventorySha256": digest(tree),
        "contractSourceFiles": files, "templates": templates, "instances": [reg, boot, doc, issued],
        "alternateDocumentPolicyId": other["policyId"],
        "independentChecks": ["Python hashlib.blake2b-224 with V3 discriminator", "Python CIP-19 enterprise address encoding"],
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "plutus-templates.json").write_bytes(blueprint_bytes)
    (out / "pilot-artifacts.json").write_text(json.dumps(evidence, indent=2) + "\n")
    for item in evidence["instances"]:
        result = item["address"] if item["purpose"] == "spend" else item["policyId"]
        print(f"{item['template']}: {result} ({item['scriptBytes']} bytes)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aiken", default="aiken")
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    build(options.aiken, options.out.resolve())
