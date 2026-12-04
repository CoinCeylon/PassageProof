use aiken/builtin
use aiken/primitive/bytearray

const max_counter = 9223372036854775807

pub type RegistryStatus {
  RegistryActive
  RegistrySuspended
  RegistryRevoked
}

pub type DocumentStatus {
  DocumentActive
  DocumentRevoked
}

// Explicit order is part of PassageProof v1. This is not the built-in Option.
pub type UnsafeEpoch {
  NoUnsafeEpoch
  UnsafeThrough(Int)
}

pub type RegistryDatum {
  schema_version: Int,
  deployment_id: ByteArray,
  registry_policy: ByteArray,
  registry_name: ByteArray,
  registry_revision: Int,
  key_epoch: Int,
  document_public_key: ByteArray,
  transaction_key_hash: ByteArray,
  status: RegistryStatus,
  unsafe_through_epoch: UnsafeEpoch,
}

pub type DocumentDatum {
  schema_version: Int,
  deployment_id: ByteArray,
  registry_policy: ByteArray,
  registry_name: ByteArray,
  document_policy: ByteArray,
  document_name: ByteArray,
  revision: Int,
  commitment: ByteArray,
  previous_header_digest: ByteArray,
  header_digest: ByteArray,
  key_epoch: Int,
  status: DocumentStatus,
}

pub type RegistryAction {
  Rotate(ByteArray)
  Suspend
  Resume
  MarkCompromised(Int)
  RevokeRegistry
}

pub type RegistryBootstrapAction {
  Bootstrap(ByteArray)
}

pub type DocumentAction {
  Revise(ByteArray)
  RevokeDocument
}

pub type DocumentMintAction {
  Issue(ByteArray)
}

// Parameter ABI for validators implemented after P1.2.
pub type SeedReference {
  transaction_id: ByteArray,
  output_index: Int,
}

pub type RegistryAsset {
  policy_id: ByteArray,
  asset_name: ByteArray,
}

fn width(value: ByteArray, count: Int) -> Bool {
  bytearray.length(value) == count
}

fn counter(value: Int) -> Bool {
  value >= 0 && value <= max_counter
}

fn identity(
  schema: Int,
  deployment: ByteArray,
  policy: ByteArray,
  name: ByteArray,
) -> Bool {
  schema == 1 && width(deployment, 32) && width(policy, 28) && width(name, 32)
}

pub fn decode_registry(raw: Data) -> RegistryDatum {
  expect d: RegistryDatum = raw
  expect
    identity(
      d.schema_version,
      d.deployment_id,
      d.registry_policy,
      d.registry_name,
    )
  expect and {
      counter(d.registry_revision),
      counter(d.key_epoch),
      width(d.document_public_key, 32),
      width(d.transaction_key_hash, 28),
      when d.unsafe_through_epoch is {
        NoUnsafeEpoch -> True
        UnsafeThrough(epoch) -> counter(epoch) && epoch <= d.key_epoch
      },
    }
  d
}

pub fn decode_document(raw: Data) -> DocumentDatum {
  expect d: DocumentDatum = raw
  expect
    identity(
      d.schema_version,
      d.deployment_id,
      d.registry_policy,
      d.registry_name,
    )
  expect and {
      width(d.document_policy, 28),
      width(d.document_name, 32),
      d.revision > 0,
      counter(d.revision),
      width(d.commitment, 32),
      width(d.previous_header_digest, 32),
      width(d.header_digest, 32),
      counter(d.key_epoch),
    }
  d
}

pub fn decode_registry_action(raw: Data) -> RegistryAction {
  expect action: RegistryAction = raw
  expect
    when action is {
      Rotate(proof) -> width(proof, 64)
      MarkCompromised(epoch) -> counter(epoch)
      _ -> True
    }
  action
}

pub fn decode_registry_bootstrap(raw: Data) -> RegistryBootstrapAction {
  expect action: RegistryBootstrapAction = raw
  let Bootstrap(proof) = action
  expect width(proof, 64)
  action
}

pub fn decode_document_action(raw: Data) -> DocumentAction {
  expect action: DocumentAction = raw
  expect
    when action is {
      Revise(signature) -> width(signature, 64)
      RevokeDocument -> True
    }
  action
}

pub fn decode_document_mint(raw: Data) -> DocumentMintAction {
  expect action: DocumentMintAction = raw
  let Issue(signature) = action
  expect width(signature, 64)
  action
}

// These encode only checked domain values. The ledger delivers Data values to validators.
pub fn registry_bytes(value: RegistryDatum) -> ByteArray {
  builtin.serialise_data(decode_registry(value))
}

pub fn document_bytes(value: DocumentDatum) -> ByteArray {
  builtin.serialise_data(decode_document(value))
}

pub fn registry_action_bytes(value: RegistryAction) -> ByteArray {
  builtin.serialise_data(decode_registry_action(value))
}

pub fn registry_bootstrap_bytes(value: RegistryBootstrapAction) -> ByteArray {
  builtin.serialise_data(decode_registry_bootstrap(value))
}

pub fn document_action_bytes(value: DocumentAction) -> ByteArray {
  builtin.serialise_data(decode_document_action(value))
}

pub fn document_mint_bytes(value: DocumentMintAction) -> ByteArray {
  builtin.serialise_data(decode_document_mint(value))
}
