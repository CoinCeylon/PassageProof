"""Independent bounded CBOR oracle and Aiken projection. Run from the repository root."""
import json
from pathlib import Path

ROOT = Path("packages/protocol/test/fixtures")
LIMIT = 2**63 - 1
PUBLIC_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
V1 = json.loads((ROOT / "protocol-v1.json").read_bytes())
SIGNATURE = V1["revisions"][0]["signature"]


def head(base, value):
    if value < 24:
        return bytes((base + value,))
    for tag, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 2 ** (width * 8):
            return bytes((base + tag,)) + value.to_bytes(width, "big")
    raise ValueError("Out of oracle range")


def cbor(value):
    if isinstance(value, int):
        return head(0 if value >= 0 else 32, value if value >= 0 else -1 - value)
    if isinstance(value, str):
        raw = bytes.fromhex(value)
        return head(64, len(raw)) + raw
    tag, fields = value
    return bytes((0xd8, 121 + tag)) + (
        b"\x9f" + b"".join(map(cbor, fields)) + b"\xff" if fields else b"\x80"
    )


def node(tag, *fields):
    return tag, fields


def ak_bytes(value):
    return f'#"{value}"'


def ak_data(value):
    if isinstance(value, int):
        return f"builtin.i_data({value})"
    if isinstance(value, str):
        return f"builtin.b_data({ak_bytes(value)})"
    tag, fields = value
    return f"builtin.constr_data({tag}, [{', '.join(map(ak_data, fields))}])"


def replace_field(value, index, replacement):
    tag, fields = value
    result = list(fields)
    result[index] = replacement
    return node(tag, *result)


source = """// Frozen independent oracle projection. Regenerate explicitly, then run aiken fmt.
use aiken/builtin
use cardano/transaction.{OutputReference}
use state_codec as state

"""
fixtures = {"schemaVersion": "1", "positive": [], "malformedData": [], "malformedCbor": [], "parameters": []}
methods = {
    "registry": ("registry_bytes", "decode_registry"),
    "document": ("document_bytes", "decode_document"),
    "registry_state": ("registry_action_bytes", "decode_registry_action"),
    "registry_bootstrap": ("registry_bootstrap_bytes", "decode_registry_bootstrap"),
    "document_state": ("document_action_bytes", "decode_document_action"),
    "document_mint": ("document_mint_bytes", "decode_document_mint"),
}


def valid(name, family, value, typed, raw):
    global source
    encoded = cbor(raw).hex()
    fixtures["positive"].append(dict(name=name, family=family, value=value, cbor=encoded))
    encode, decode = methods[family]
    # Compare native output to independent bytes and decode from raw Data.
    source += f"""test {name}() {{
  let typed = {typed}
  let raw = {ak_data(raw)}
  state.{encode}(typed) == {ak_bytes(encoded)} &&
    state.{decode}(raw) == typed &&
    state.{encode}(state.{decode}(raw)) == {ak_bytes(encoded)}
}}

"""


def invalid(name, family, raw):
    global source
    fixtures["malformedData"].append(dict(name=name, family=family, cbor=cbor(raw).hex()))
    _, decode = methods[family]
    # Returning True after decoding forces an actual evaluation failure to pass.
    source += f"""test reject_{name}() fail {{
  let decoded = state.{decode}({ak_data(raw)})
  builtin.serialise_data(decoded) != #""
}}

"""


h = V1["revisions"][0]["input"]
identity = dict(schemaVersion="1", deploymentId=h["deploymentId"],
                registryPolicy=h["registryPolicy"], registryName=h["registryName"])
registry_names = ["active", "suspended", "revoked"]
registry_acts = ["RegistryActive", "RegistrySuspended", "RegistryRevoked"]
registry_raw = None
for i, (revision, epoch, through) in enumerate(((0, 0, None), (2**53 + 1, 24, 0), (LIMIT, LIMIT, LIMIT))):
    wallet = "51" * 28
    value = dict(identity, registryRevision=str(revision), keyEpoch=str(epoch), documentPublicKey=PUBLIC_KEY,
                 transactionKeyHash=wallet, status=registry_names[i], unsafeThroughEpoch=None if through is None else str(through))
    marker = node(0) if through is None else node(1, through)
    raw = node(0, 1, h["deploymentId"], h["registryPolicy"], h["registryName"], revision, epoch,
               PUBLIC_KEY, wallet, node(i), marker)
    typed = (f'state.RegistryDatum {{ schema_version: 1, deployment_id: {ak_bytes(h["deploymentId"])}, '
             f'registry_policy: {ak_bytes(h["registryPolicy"])}, registry_name: {ak_bytes(h["registryName"])}, '
             f'registry_revision: {revision}, key_epoch: {epoch}, document_public_key: {ak_bytes(PUBLIC_KEY)}, '
             f'transaction_key_hash: {ak_bytes(wallet)}, status: state.{registry_acts[i]}, '
             f'unsafe_through_epoch: '+("state.NoUnsafeEpoch" if through is None else f"state.UnsafeThrough({through})")+" }")
    valid("registry_" + registry_names[i], "registry", value, typed, raw)
    if i == 1:
        registry_raw = raw

document_raw = None
for i, (fixture, revision, epoch) in enumerate(zip(V1["revisions"], (1, LIMIT), (0, 2**53 + 1))):
    h = fixture["input"]
    value = dict(identity, documentPolicy=h["documentPolicy"], documentName=h["documentName"], revision=str(revision),
                 commitment=h["commitment"], previousHeaderDigest=h["previousHeaderDigest"],
                 headerDigest=fixture["digest"], keyEpoch=str(epoch), status=("active", "revoked")[i])
    raw = node(0, 1, h["deploymentId"], h["registryPolicy"], h["registryName"], h["documentPolicy"], h["documentName"],
               revision, h["commitment"], h["previousHeaderDigest"], fixture["digest"], epoch, node(i))
    status = ("DocumentActive", "DocumentRevoked")[i]
    typed = (f'state.DocumentDatum {{ schema_version: 1, deployment_id: {ak_bytes(h["deploymentId"])}, '
             f'registry_policy: {ak_bytes(h["registryPolicy"])}, registry_name: {ak_bytes(h["registryName"])}, '
             f'document_policy: {ak_bytes(h["documentPolicy"])}, document_name: {ak_bytes(h["documentName"])}, '
             f'revision: {revision}, commitment: {ak_bytes(h["commitment"])}, previous_header_digest: {ak_bytes(h["previousHeaderDigest"])}, '
             f'header_digest: {ak_bytes(fixture["digest"])}, key_epoch: {epoch}, status: state.{status} }}')
    valid(f'document_{value["status"]}', "document", value, typed, raw)
    document_raw = raw

for family, name, action, tag, payload in (
    ("registry_state", "rotate", "Rotate", 0, "newKeyProof"),
    ("registry_state", "suspend", "Suspend", 1, None),
    ("registry_state", "resume", "Resume", 2, None),
    ("registry_state", "markCompromised", "MarkCompromised", 3, "throughEpoch"),
    ("registry_state", "revoke", "RevokeRegistry", 4, None),
    ("registry_bootstrap", "bootstrap", "Bootstrap", 0, "newKeyProof"),
    ("document_state", "revise", "Revise", 0, "signature"),
    ("document_state", "revoke", "RevokeDocument", 1, None),
    ("document_mint", "issue", "Issue", 0, "signature"),
):
    raw_payload = LIMIT if payload == "throughEpoch" else SIGNATURE
    typed_payload = str(raw_payload) if isinstance(raw_payload, int) else ak_bytes(raw_payload)
    value = dict(action=name)
    if payload:
        value[payload] = str(raw_payload)
    valid(f"{family}_{name.lower()}", family, value,
          f"state.{action}" + (f"({typed_payload})" if payload else ""),
          node(tag, raw_payload) if payload else node(tag))

for name, family, raw in (
    ("wrong_datum_tag", "registry", node(1, *registry_raw[1])),
    ("registry_extra", "registry", node(0, *registry_raw[1], 1)),
    ("registry_missing", "registry", node(0, *registry_raw[1][:-1])),
    ("registry_schema", "registry", replace_field(registry_raw, 0, 2)),
    ("registry_status", "registry", replace_field(registry_raw, 8, node(3))),
    ("registry_status_fields", "registry", replace_field(registry_raw, 8, node(1, 0))),
    ("unsafe_none_fields", "registry", replace_field(registry_raw, 9, node(0, 0))),
    ("unsafe_some_empty", "registry", replace_field(registry_raw, 9, node(1))),
    ("unsafe_some_wrong_type", "registry", replace_field(registry_raw, 9, node(1, "00"))),
    ("unsafe_future", "registry", replace_field(registry_raw, 9, node(1, 25))),
    ("unsafe_negative", "registry", replace_field(registry_raw, 9, node(1, -1))),
    ("epoch_overflow", "registry", replace_field(registry_raw, 5, LIMIT + 1)),
    ("registry_key_width", "registry", replace_field(registry_raw, 6, "00")),
    ("document_zero_revision", "document", replace_field(document_raw, 6, 0)),
    ("document_bad_digest", "document", replace_field(document_raw, 9, "01")),
    ("document_unknown_status", "document", replace_field(document_raw, 11, node(2))),
    ("document_extra", "document", node(0, *document_raw[1], 1)),
    ("wrong_field_order", "document", replace_field(replace_field(document_raw, 4, h["documentName"]), 5, h["documentPolicy"])),
    ("rotate_short", "registry_state", node(0, "00")),
    ("rotate_extra", "registry_state", node(0, SIGNATURE, 0)),
    ("suspend_extra", "registry_state", node(1, 0)),
    ("unknown_registry_redeemer", "registry_state", node(5)),
    ("negative_epoch", "registry_state", node(3, -1)),
    ("rollover_epoch", "registry_state", node(3, LIMIT + 1)),
    ("bootstrap_wrong_tag", "registry_bootstrap", node(1, SIGNATURE)),
    ("revoke_extra", "document_state", node(1, SIGNATURE)),
    ("revise_wrong_payload", "document_state", node(0, 42)),
    ("issue_missing", "document_mint", node(0)),
    ("issue_wrong_tag", "document_mint", node(1, SIGNATURE)),
):
    invalid(name, family, raw)

suspend = next(v["cbor"] for v in fixtures["positive"] if v["name"] == "registry_state_suspend")
revise = next(v["cbor"] for v in fixtures["positive"] if v["name"] == "document_state_revise")
for name, family, encoded in (
    ("trailing", "registry_state", suspend + "00"),
    ("truncated", "document_state", revise[:-2]),
    ("nonminimal_tag", "registry_state", "d9007a80"),
    ("nonminimal_integer", "registry_state", "d87c9f1800ff"),
    ("definite_nonempty_fields", "document_state", revise[:4] + "81" + revise[6:-2]),
    ("indefinite_empty_fields", "registry_state", "d87a9fff"),
    ("nonminimal_bytes_length", "document_state", revise[:6] + "590040" + revise[10:]),
    ("unsupported_map", "registry_state", "a0"),
    ("unsupported_text", "registry_state", "6161"),
    ("oversized_input", "registry_state", "00" * 1025),
):
    fixtures["malformedCbor"].append(dict(name=name, family=family, cbor=encoded))

# These two composite shapes are the manifest parameter ABI, independent of scripts.
for name, raw, typed in (
    ("seed_reference", node(0, "62" * 32, 2**32 - 1),
     f'state.SeedReference {{ transaction_id: {ak_bytes("62"*32)}, output_index: 4294967295 }}'),
    ("registry_asset", node(0, "5c" * 28, "91" * 32),
     f'state.RegistryAsset {{ policy_id: {ak_bytes("5c"*28)}, asset_name: {ak_bytes("91"*32)} }}'),
):
    encoded = cbor(raw).hex()
    fixtures["parameters"].append(dict(name=name, values=[str(value) for value in raw[1]], cbor=encoded))
    source += f"""test {name}_parameter() {{
  let typed = {typed}
  builtin.serialise_data(typed) == {ak_bytes(encoded)}
}}

"""

source += f"""test seed_parameter_agrees_with_cardano_output_reference() {{
  let input = OutputReference {{ transaction_id: {ak_bytes("62"*32)}, output_index: 4294967295 }}
  let encoded = {ak_bytes(fixtures["parameters"][0]["cbor"])}
  builtin.serialise_data(input) == encoded
}}
"""

(ROOT / "state-v1.json").write_text(json.dumps(fixtures, indent=2) + "\n")
Path("contracts/cardano/lib/state_vectors.ak").write_text(source)
