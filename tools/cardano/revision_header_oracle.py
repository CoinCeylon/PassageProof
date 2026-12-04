"""Reconstruct v1 revision-2 bytes from local synthetic inputs passed on stdin."""
import hashlib
import json
import sys

def sha(data):
    return hashlib.sha256(data).digest()

data = json.load(sys.stdin)
fields = data["fields"]
assert fields["action"] == "revise" and fields["revision"] == "2" and fields["keyEpoch"] == "0"
pdf = bytes.fromhex(data["pdf"])
opening = bytes.fromhex(data["opening"])
meta = data["metadata"]
assert int(meta["byteLength"]) == len(pdf) and len(opening) == 32
metadata = json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
commitment = sha(b"PassageProof:commit:v1\0" + opening + sha(pdf) + sha(metadata))
assert commitment.hex() == fields["commitment"]
def uint(name, width):
    return int(fields[name]).to_bytes(width, "big")
identity = b"".join(bytes.fromhex(fields[name]) for name in (
    "deploymentId", "registryPolicy", "registryName", "documentPolicy", "documentName"
))
wire = (b"PassageProof:revision:v1\0" + uint("schemaVersion", 2) + uint("networkMagic", 4) +
        identity + b"\x02" + uint("revision", 8) + bytes.fromhex(fields["previousHeaderDigest"]) +
        commitment + uint("keyEpoch", 8))
assert len(wire) == 264 and wire.hex() == data["headerBytes"]
assert sha(wire).hex() == data["headerDigest"]
print(json.dumps({"result": "PASS", "headerDigest": sha(wire).hex(), "commitment": commitment.hex(),
                  "pdfDigestAgreement": sha(pdf).hex() == data["fileDigest"],
                  "metadataDigestAgreement": sha(metadata).hex() == data["metadataDigest"]}))
