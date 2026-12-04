use cardano/address
use cardano/assets
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}
use lifecycle_document_state
use lifecycle_registry_state
use pilot_vectors as v
use state_codec as state

const governance = #"41414141414141414141414141414141414141414141414141414141"

const registry_hash =
  #"61616161616161616161616161616161616161616161616161616161"

const document_hash =
  #"72727272727272727272727272727272727272727272727272727272"

const zero32 =
  #"0000000000000000000000000000000000000000000000000000000000000000"

const new_wallet = #"52525252525252525252525252525252525252525252525252525252"

const new_pub =
  #"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"

const new_proof =
  #"e06966b259a40faafc34edc81784d1ba8ed1e664b5771112923b43199cd8f7dffa9f2a1292c740c3cd4165465d77107729281f9eb25a57f96ae28f328e0fa106"

const ada = 4000000

fn reg_asset() -> state.RegistryAsset {
  state.RegistryAsset {
    policy_id: v.registry_policy,
    asset_name: v.registry_name,
  }
}

fn reg_datum() -> state.RegistryDatum {
  state.RegistryDatum {
    schema_version: 1,
    deployment_id: v.deployment,
    registry_policy: v.registry_policy,
    registry_name: v.registry_name,
    registry_revision: 0,
    key_epoch: 0,
    document_public_key: v.issuer_public_key,
    transaction_key_hash: v.issuer_wallet,
    status: state.RegistryActive,
    unsafe_through_epoch: state.NoUnsafeEpoch,
  }
}

fn reg_out(datum: state.RegistryDatum) -> Output {
  Output {
    address: address.from_script(registry_hash),
    value: assets.from_asset(v.registry_policy, v.registry_name, 1)
      |> assets.add("", "", ada),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

fn reg_in(datum: state.RegistryDatum) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"9999999999999999999999999999999999999999999999999999999999999999",
      output_index: 0,
    },
    output: reg_out(datum),
  }
}

fn doc_datum_1() -> state.DocumentDatum {
  state.DocumentDatum {
    schema_version: 1,
    deployment_id: v.deployment,
    registry_policy: v.registry_policy,
    registry_name: v.registry_name,
    document_policy: v.document_policy,
    document_name: v.document_name,
    revision: 1,
    commitment: v.commitment_1,
    previous_header_digest: zero32,
    header_digest: v.header_1,
    key_epoch: 0,
    status: state.DocumentActive,
  }
}

fn doc_datum_2() -> state.DocumentDatum {
  state.DocumentDatum {
    ..doc_datum_1(),
    revision: 2,
    commitment: v.commitment_2,
    previous_header_digest: v.header_1,
    header_digest: v.header_2,
  }
}

fn doc_out(datum: state.DocumentDatum) -> Output {
  Output {
    address: address.from_script(document_hash),
    value: assets.from_asset(v.document_policy, v.document_name, 1)
      |> assets.add("", "", ada),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

fn doc_in(datum: state.DocumentDatum) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"8888888888888888888888888888888888888888888888888888888888888888",
      output_index: 0,
    },
    output: doc_out(datum),
  }
}

fn empty_tx() -> Transaction {
  Transaction { ..transaction.placeholder, extra_signatories: [governance] }
}

test suspend_valid() {
  let current = reg_datum()
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    status: state.RegistrySuspended,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Suspend,
    input.output_reference,
    tx,
  )
}

test resume_valid() {
  let current = state.RegistryDatum {
    ..reg_datum(),
    registry_revision: 1,
    status: state.RegistrySuspended,
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 2,
    status: state.RegistryActive,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Resume,
    input.output_reference,
    tx,
  )
}

test mark_compromised_valid() {
  let current = reg_datum()
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    status: state.RegistrySuspended,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.MarkCompromised(0),
    input.output_reference,
    tx,
  )
}

test rotate_valid() {
  let current = state.RegistryDatum {
    ..reg_datum(),
    registry_revision: 1,
    status: state.RegistrySuspended,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 2,
    key_epoch: 1,
    document_public_key: new_pub,
    transaction_key_hash: new_wallet,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
    extra_signatories: [governance, new_wallet],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Rotate(new_proof),
    input.output_reference,
    tx,
  )
}

test revoke_registry_from_suspended_valid() {
  let current = state.RegistryDatum {
    ..reg_datum(),
    registry_revision: 1,
    status: state.RegistrySuspended,
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 2,
    status: state.RegistryRevoked,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.RevokeRegistry,
    input.output_reference,
    tx,
  )
}

test rejects_suspend_without_governance() fail {
  let current = reg_datum()
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    status: state.RegistrySuspended,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Suspend,
    input.output_reference,
    tx,
  )
}

test rejects_resume_when_epoch_marked_unsafe() fail {
  let current = state.RegistryDatum {
    ..reg_datum(),
    registry_revision: 1,
    status: state.RegistrySuspended,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 2,
    status: state.RegistryActive,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Resume,
    input.output_reference,
    tx,
  )
}

test rejects_mark_compromised_non_increasing_epoch() fail {
  let current = state.RegistryDatum {
    ..reg_datum(),
    registry_revision: 2,
    key_epoch: 1,
    document_public_key: new_pub,
    transaction_key_hash: new_wallet,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 3,
    status: state.RegistrySuspended,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.MarkCompromised(0),
    input.output_reference,
    tx,
  )
}

test rejects_rotate_reusing_document_key() fail {
  let current = reg_datum()
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    key_epoch: 1,
    transaction_key_hash: new_wallet,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
    extra_signatories: [governance, new_wallet],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Rotate(new_proof),
    input.output_reference,
    tx,
  )
}

test rejects_rotate_without_new_wallet_signature() fail {
  let current = reg_datum()
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    key_epoch: 1,
    document_public_key: new_pub,
    transaction_key_hash: new_wallet,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Rotate(new_proof),
    input.output_reference,
    tx,
  )
}

test rejects_rotate_after_registry_revoked() fail {
  let current = state.RegistryDatum {
    ..reg_datum(),
    status: state.RegistryRevoked,
  }
  let next = state.RegistryDatum {
    ..current,
    registry_revision: 1,
    key_epoch: 1,
    document_public_key: new_pub,
    transaction_key_hash: new_wallet,
  }
  let input = reg_in(current)
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    outputs: [reg_out(next)],
    extra_signatories: [governance, new_wallet],
  }
  lifecycle_registry_state.lifecycle_registry_state.spend(
    v.deployment,
    1,
    governance,
    Some(current),
    state.Rotate(new_proof),
    input.output_reference,
    tx,
  )
}

test doc_revise_valid() {
  let current = doc_datum_1()
  let next = doc_datum_2()
  let input = doc_in(current)
  let reg = reg_in(reg_datum())
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.Revise(v.signature_2),
    input.output_reference,
    tx,
  )
}

test doc_revoke_issuer_branch_valid() {
  let current = doc_datum_1()
  let next = state.DocumentDatum { ..current, status: state.DocumentRevoked }
  let input = doc_in(current)
  let reg = reg_in(reg_datum())
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.RevokeDocument,
    input.output_reference,
    tx,
  )
}

test doc_revoke_governance_branch_when_registry_revoked() {
  let current = doc_datum_1()
  let next = state.DocumentDatum { ..current, status: state.DocumentRevoked }
  let input = doc_in(current)
  let reg = reg_in(
    state.RegistryDatum {
      ..reg_datum(),
      status: state.RegistryRevoked,
      unsafe_through_epoch: state.UnsafeThrough(0),
    },
  )
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [governance],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.RevokeDocument,
    input.output_reference,
    tx,
  )
}

test rejects_doc_revoke_issuer_when_registry_suspended() fail {
  let current = doc_datum_1()
  let next = state.DocumentDatum { ..current, status: state.DocumentRevoked }
  let input = doc_in(current)
  let reg = reg_in(
    state.RegistryDatum { ..reg_datum(), status: state.RegistrySuspended },
  )
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.RevokeDocument,
    input.output_reference,
    tx,
  )
}

test rejects_doc_revoke_issuer_when_epoch_compromised() fail {
  let current = doc_datum_1()
  let next = state.DocumentDatum { ..current, status: state.DocumentRevoked }
  let input = doc_in(current)
  let reg = reg_in(
    state.RegistryDatum {
      ..reg_datum(),
      unsafe_through_epoch: state.UnsafeThrough(0),
    },
  )
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.RevokeDocument,
    input.output_reference,
    tx,
  )
}

test rejects_post_revocation_revision() fail {
  let current = state.DocumentDatum {
    ..doc_datum_1(),
    status: state.DocumentRevoked,
  }
  let next = doc_datum_2()
  let input = doc_in(current)
  let reg = reg_in(reg_datum())
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.Revise(v.signature_2),
    input.output_reference,
    tx,
  )
}

test rejects_doc_revise_when_registry_suspended() fail {
  let current = doc_datum_1()
  let next = doc_datum_2()
  let input = doc_in(current)
  let reg = reg_in(
    state.RegistryDatum { ..reg_datum(), status: state.RegistrySuspended },
  )
  let tx = Transaction {
    ..empty_tx(),
    inputs: [input],
    reference_inputs: [reg],
    outputs: [doc_out(next)],
    extra_signatories: [v.issuer_wallet],
  }
  lifecycle_document_state.lifecycle_document_state.spend(
    reg_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(current),
    state.Revise(v.signature_2),
    input.output_reference,
    tx,
  )
}
