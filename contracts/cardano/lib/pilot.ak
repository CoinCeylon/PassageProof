use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{sha2_256}
use aiken/primitive/bytearray
use cardano/address.{Address, Script}
use cardano/assets.{Assets, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}
use protocol
use state_codec as state

pub fn valid_parameters(
  deployment: ByteArray,
  network: Int,
  governance: ByteArray,
) -> Bool {
  bytearray.length(deployment) == 32 && network == 1 && bytearray.length(
    governance,
  ) == 28
}

fn valid_asset(asset: state.RegistryAsset) -> Bool {
  bytearray.length(asset.policy_id) == 28 && bytearray.length(asset.asset_name) == 32
}

fn signed(tx: Transaction, signer: ByteArray) -> Bool {
  list.has(tx.extra_signatories, signer)
}

fn contains_token(value: Assets, policy: PolicyId, name: ByteArray) -> Bool {
  assets.quantity_of(value, policy, name) != 0
}

fn state_value(value: Assets, policy: PolicyId, name: ByteArray) -> Bool {
  assets.lovelace_of(value) > 0 && assets.without_lovelace(value) == assets.from_asset(
    policy,
    name,
    1,
  )
}

fn inline(output: Output) -> Data {
  expect InlineDatum(data) = output.datum
  data
}

fn one_state_output(
  tx: Transaction,
  address: Address,
  policy: PolicyId,
  name: ByteArray,
) -> Output {
  // Count the payment credential so a different stake credential cannot evade uniqueness.
  expect [output] = list.filter(
    tx.outputs,
    fn(out) {
      out.address.payment_credential == address.payment_credential || contains_token(
        out.value,
        policy,
        name,
      )
    },
  )
  expect output.address == address && state_value(output.value, policy, name)
  output
}

fn mint_once(
  tx: Transaction,
  seed: state.SeedReference,
  policy: PolicyId,
  registry: Bool,
) -> ByteArray {
  let reference = OutputReference {
    transaction_id: seed.transaction_id,
    output_index: seed.output_index,
  }
  let name = sha2_256(
    protocol.asset_bytes(registry, seed.transaction_id, seed.output_index),
  )
  expect [_] = list.filter(
    tx.inputs,
    fn(input) { input.output_reference == reference },
  )
  expect dict.to_pairs(assets.tokens(tx.mint, policy)) == [Pair(name, 1)]
  expect
    !list.any(
      tx.inputs,
      fn(input) { contains_token(input.output.value, policy, name) },
    )
  name
}

pub fn bootstrap(
  seed: state.SeedReference,
  registry_hash: ByteArray,
  deployment: ByteArray,
  network: Int,
  governance: ByteArray,
  redeemer: Data,
  policy: PolicyId,
  tx: Transaction,
) -> Bool {
  expect
    valid_parameters(deployment, network, governance) && bytearray.length(
      registry_hash,
    ) == 28
  let state.Bootstrap(proof) = state.decode_registry_bootstrap(redeemer)
  let name = mint_once(tx, seed, policy, True)
  let output = one_state_output(
    tx,
    address.from_script(registry_hash),
    policy,
    name,
  )
  let datum = state.decode_registry(inline(output))
  expect
    datum.deployment_id == deployment && datum.registry_policy == policy && datum.registry_name == name
  expect datum.registry_revision == 0 && datum.key_epoch == 0
  expect
    datum.status == state.RegistryActive && datum.unsafe_through_epoch == state.NoUnsafeEpoch
  expect
    datum.transaction_key_hash != governance && signed(tx, governance) && signed(
      tx,
      datum.transaction_key_hash,
    )
  protocol.verify_enrollment(
    protocol.Enrollment {
      network,
      deployment,
      registry_policy: policy,
      registry_name: name,
      epoch: datum.key_epoch,
      wallet: datum.transaction_key_hash,
      key: datum.document_public_key,
    },
    network,
    deployment,
    proof,
  )
}

fn active_registry(
  tx: Transaction,
  asset: state.RegistryAsset,
  registry_hash: ByteArray,
  deployment: ByteArray,
) -> state.RegistryDatum {
  expect valid_asset(asset) && bytearray.length(registry_hash) == 28
  expect [reference] = list.filter(
    tx.reference_inputs,
    fn(input) {
      contains_token(input.output.value, asset.policy_id, asset.asset_name)
    },
  )
  expect
    !list.any(
      tx.inputs,
      fn(input) {
        input.output_reference == reference.output_reference || contains_token(
          input.output.value,
          asset.policy_id,
          asset.asset_name,
        )
      },
    )
  let output = reference.output
  expect output.address == address.from_script(registry_hash)
  expect state_value(output.value, asset.policy_id, asset.asset_name)
  let datum = state.decode_registry(inline(output))
  expect
    datum.deployment_id == deployment && datum.registry_policy == asset.policy_id && datum.registry_name == asset.asset_name
  expect datum.status == state.RegistryActive
  expect
    when datum.unsafe_through_epoch is {
      state.NoUnsafeEpoch -> True
      state.UnsafeThrough(epoch) -> datum.key_epoch > epoch
    }
  expect signed(tx, datum.transaction_key_hash)
  datum
}

fn matches_deployment(
  datum: state.DocumentDatum,
  asset: state.RegistryAsset,
  deployment: ByteArray,
) -> Bool {
  datum.deployment_id == deployment && datum.registry_policy == asset.policy_id && datum.registry_name == asset.asset_name
}

fn header(
  datum: state.DocumentDatum,
  network: Int,
  action: Int,
) -> protocol.Revision {
  protocol.Revision {
    schema: datum.schema_version,
    network,
    deployment: datum.deployment_id,
    registry_policy: datum.registry_policy,
    registry_name: datum.registry_name,
    document_policy: datum.document_policy,
    document_name: datum.document_name,
    action,
    revision: datum.revision,
    previous: datum.previous_header_digest,
    commitment: datum.commitment,
    epoch: datum.key_epoch,
  }
}

fn verify_next(
  datum: state.DocumentDatum,
  registry: state.RegistryDatum,
  network: Int,
  deployment: ByteArray,
  action: Int,
  prior: Option<ByteArray>,
  signature: ByteArray,
) -> Bool {
  expect
    datum.status == state.DocumentActive && datum.key_epoch == registry.key_epoch
  let digest = sha2_256(
    protocol.revision_bytes(
      header(datum, network, action),
      network,
      deployment,
      prior,
    ),
  )
  datum.header_digest == digest && protocol.verify_digest(
    registry.document_public_key,
    digest,
    signature,
  )
}

pub fn issue(
  seed: state.SeedReference,
  document_hash: ByteArray,
  registry_asset: state.RegistryAsset,
  registry_hash: ByteArray,
  deployment: ByteArray,
  network: Int,
  redeemer: Data,
  policy: PolicyId,
  tx: Transaction,
) -> Bool {
  expect
    network == 1 && bytearray.length(deployment) == 32 && bytearray.length(
      document_hash,
    ) == 28
  let state.Issue(signature) = state.decode_document_mint(redeemer)
  let name = mint_once(tx, seed, policy, False)
  let registry = active_registry(tx, registry_asset, registry_hash, deployment)
  let output = one_state_output(
    tx,
    address.from_script(document_hash),
    policy,
    name,
  )
  let datum = state.decode_document(inline(output))
  expect matches_deployment(datum, registry_asset, deployment)
  expect datum.document_policy == policy && datum.document_name == name
  verify_next(datum, registry, network, deployment, 1, None, signature)
}

pub fn revise(
  registry_asset: state.RegistryAsset,
  registry_hash: ByteArray,
  deployment: ByteArray,
  network: Int,
  governance: ByteArray,
  datum: Option<Data>,
  redeemer: Data,
  own_ref: OutputReference,
  tx: Transaction,
) -> Bool {
  expect valid_parameters(deployment, network, governance)
  // Revocation intentionally fails until the separately approved lifecycle phase.
  expect state.Revise(signature) = state.decode_document_action(redeemer)
  expect Some(data) = datum
  expect Some(Input { output: own, .. }) = transaction.find_input(
    tx.inputs,
    own_ref,
  )
  expect Script(own_hash) = own.address.payment_credential
  expect own.address == address.from_script(own_hash) && inline(own) == data
  let current = state.decode_document(data)
  expect
    matches_deployment(current, registry_asset, deployment) && current.status == state.DocumentActive
  let policy = current.document_policy
  let name = current.document_name
  expect [_] = list.filter(
    tx.inputs,
    fn(input) {
      input.output.address.payment_credential == own.address.payment_credential || contains_token(
        input.output.value,
        policy,
        name,
      )
    },
  )
  expect state_value(own.value, policy, name)
  expect dict.to_pairs(assets.tokens(tx.mint, policy)) == []
  let registry = active_registry(tx, registry_asset, registry_hash, deployment)
  let output = one_state_output(tx, own.address, policy, name)
  expect assets.lovelace_of(output.value) >= assets.lovelace_of(own.value)
  let next = state.decode_document(inline(output))
  expect matches_deployment(next, registry_asset, deployment)
  expect next.document_policy == policy && next.document_name == name
  expect
    next.revision == current.revision + 1 && next.commitment != current.commitment
  expect next.previous_header_digest == current.header_digest
  verify_next(
    next,
    registry,
    network,
    deployment,
    2,
    Some(current.header_digest),
    signature,
  )
}

pub fn registry_spend_disabled(
  deployment: ByteArray,
  network: Int,
  governance: ByteArray,
) -> Bool {
  expect valid_parameters(deployment, network, governance)
  False
}
