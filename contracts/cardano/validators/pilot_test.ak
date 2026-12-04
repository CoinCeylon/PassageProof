use aiken/builtin
use cardano/address
use cardano/assets
use cardano/script_context
use cardano/transaction.{
  DatumHash, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use document_mint
use document_state
use pilot
use pilot_vectors as v
use registry_bootstrap
use registry_state
use state_codec as state

const governance = #"41414141414141414141414141414141414141414141414141414141"

const registry_hash =
  #"61616161616161616161616161616161616161616161616161616161"

const document_hash =
  #"72727272727272727272727272727272727272727272727272727272"

const other_hash = #"92929292929292929292929292929292929292929292929292929292"

const zero32 =
  #"0000000000000000000000000000000000000000000000000000000000000000"

const ada = 4000000

fn registry_seed() -> state.SeedReference {
  state.SeedReference {
    transaction_id: #"2222222222222222222222222222222222222222222222222222222222222222",
    output_index: 0,
  }
}

fn document_seed() -> state.SeedReference {
  state.SeedReference {
    transaction_id: #"3232323232323232323232323232323232323232323232323232323232323232",
    output_index: 4294967295,
  }
}

fn registry_asset() -> state.RegistryAsset {
  state.RegistryAsset {
    policy_id: v.registry_policy,
    asset_name: v.registry_name,
  }
}

fn seed_input(seed: state.SeedReference) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: seed.transaction_id,
      output_index: seed.output_index,
    },
    output: Output {
      address: address.from_verification_key(v.issuer_wallet),
      value: assets.from_lovelace(ada),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

fn registry_datum() -> state.RegistryDatum {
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

fn registry_out(datum: state.RegistryDatum) -> Output {
  Output {
    address: address.from_script(registry_hash),
    value: assets.from_asset(v.registry_policy, v.registry_name, 1)
      |> assets.add("", "", ada),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

fn registry_ref() -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"4444444444444444444444444444444444444444444444444444444444444444",
      output_index: 0,
    },
    output: registry_out(registry_datum()),
  }
}

fn first_datum() -> state.DocumentDatum {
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

fn next_datum() -> state.DocumentDatum {
  state.DocumentDatum {
    ..first_datum(),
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

fn doc_input() -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"5555555555555555555555555555555555555555555555555555555555555555",
      output_index: 0,
    },
    output: doc_out(first_datum()),
  }
}

fn bootstrap_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [seed_input(registry_seed())],
    outputs: [registry_out(registry_datum())],
    mint: assets.from_asset(v.registry_policy, v.registry_name, 1),
    extra_signatories: [governance, v.issuer_wallet],
  }
}

fn issue_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [seed_input(document_seed())],
    reference_inputs: [registry_ref()],
    outputs: [doc_out(first_datum())],
    mint: assets.from_asset(v.document_policy, v.document_name, 1),
    extra_signatories: [v.issuer_wallet],
  }
}

fn revise_tx() -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [doc_input()],
    reference_inputs: [registry_ref()],
    outputs: [doc_out(next_datum())],
    extra_signatories: [v.issuer_wallet],
  }
}

fn bootstrap(tx: Transaction, proof: ByteArray) -> Bool {
  registry_bootstrap.registry_bootstrap.mint(
    registry_seed(),
    registry_hash,
    v.deployment,
    1,
    governance,
    state.Bootstrap(proof),
    v.registry_policy,
    tx,
  )
}

fn issue(tx: Transaction, proof: ByteArray) -> Bool {
  document_mint.document_mint.mint(
    document_seed(),
    document_hash,
    registry_asset(),
    registry_hash,
    v.deployment,
    1,
    state.Issue(proof),
    v.document_policy,
    tx,
  )
}

fn revise(tx: Transaction, proof: ByteArray) -> Bool {
  document_state.document_state.spend(
    registry_asset(),
    registry_hash,
    v.deployment,
    1,
    governance,
    Some(first_datum()),
    state.Revise(proof),
    doc_input().output_reference,
    tx,
  )
}

test bootstrap_valid() {
  bootstrap(bootstrap_tx(), v.enrollment_proof)
}

test issue_valid() {
  issue(issue_tx(), v.signature_1)
}

test revise_valid() {
  revise(revise_tx(), v.signature_2)
}

test revise_with_added_ada_and_unrelated_change() {
  let output = doc_out(next_datum())
  let change = seed_input(document_seed()).output
  revise(
    Transaction {
      ..revise_tx(),
      outputs: [
        Output { ..output, value: assets.add(output.value, "", "", 1) },
        change,
      ],
    },
    v.signature_2,
  )
}

test issue_ignores_unrelated_reference() {
  issue(
    Transaction {
      ..issue_tx(),
      reference_inputs: [registry_ref(), seed_input(registry_seed())],
    },
    v.signature_1,
  )
}

test rejects_registry_spend_even_with_governance_and_valid_redeemer() fail {
  expect
    registry_state.registry_state.spend(
      v.deployment,
      1,
      governance,
      Some(registry_datum()),
      state.Suspend,
      registry_ref().output_reference,
      Transaction { ..bootstrap_tx(), inputs: [registry_ref()] },
    )
  True
}

test rejects_document_revocation_even_with_both_signers() fail {
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      Some(first_datum()),
      state.RevokeDocument,
      doc_input().output_reference,
      Transaction {
        ..revise_tx(),
        extra_signatories: [governance, v.issuer_wallet],
      },
    )
  True
}

test rejects_unknown_registry_mint_action() fail {
  let malformed = builtin.constr_data(2, [])
  expect
    pilot.bootstrap(
      registry_seed(),
      registry_hash,
      v.deployment,
      1,
      governance,
      malformed,
      v.registry_policy,
      bootstrap_tx(),
    )
  True
}

test rejects_unknown_document_mint_action() fail {
  let malformed = builtin.constr_data(2, [])
  expect
    pilot.issue(
      document_seed(),
      document_hash,
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      malformed,
      v.document_policy,
      issue_tx(),
    )
  True
}

test rejects_nonspending_document_input() fail {
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      Some(first_datum()),
      state.Revise(v.signature_2),
      registry_ref().output_reference,
      revise_tx(),
    )
  True
}

test rejects_missing_handler_datum() fail {
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      None,
      state.Revise(v.signature_2),
      doc_input().output_reference,
      revise_tx(),
    )
  True
}

test rejects_different_supplied_datum() fail {
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      Some(next_datum()),
      state.Revise(v.signature_2),
      doc_input().output_reference,
      revise_tx(),
    )
  True
}

test rejects_bootstrap_seed_only_reference() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        inputs: [],
        reference_inputs: [seed_input(registry_seed())],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_seed() fail {
  expect
    bootstrap(
      Transaction { ..bootstrap_tx(), inputs: [seed_input(document_seed())] },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_remint_existing_asset() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        inputs: [seed_input(registry_seed()), registry_ref()],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_extra_mint_name() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        mint: assets.add(bootstrap_tx().mint, v.registry_policy, #"01", 1),
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_bad_mint_quantity() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        mint: assets.from_asset(v.registry_policy, v.registry_name, 2),
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_burn() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        mint: assets.from_asset(v.registry_policy, v.registry_name, -1),
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_no_governance() fail {
  expect
    bootstrap(
      Transaction { ..bootstrap_tx(), extra_signatories: [v.issuer_wallet] },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_no_issuer() fail {
  expect
    bootstrap(
      Transaction { ..bootstrap_tx(), extra_signatories: [governance] },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wallet_is_governance() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum {
              ..registry_datum(),
              transaction_key_hash: governance,
            },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_output_address() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          Output {
            ..registry_out(registry_datum()),
            address: address.from_script(other_hash),
          },
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_status() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum {
              ..registry_datum(),
              status: state.RegistrySuspended,
            },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_epoch() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(state.RegistryDatum { ..registry_datum(), key_epoch: 1 }),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_revision() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum { ..registry_datum(), registry_revision: 1 },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_policy() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum {
              ..registry_datum(),
              registry_policy: other_hash,
            },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_name() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum { ..registry_datum(), registry_name: zero32 },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_wrong_deployment() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum { ..registry_datum(), deployment_id: zero32 },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_unsafe_initial_epoch() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(
            state.RegistryDatum {
              ..registry_datum(),
              unsafe_through_epoch: state.UnsafeThrough(0),
            },
          ),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_extra_output() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          registry_out(registry_datum()),
          registry_out(registry_datum()),
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_missing_inline() fail {
  expect
    bootstrap(
      Transaction {
        ..bootstrap_tx(),
        outputs: [
          Output { ..registry_out(registry_datum()), datum: DatumHash(zero32) },
        ],
      },
      v.enrollment_proof,
    )
  True
}

test rejects_issue_no_registry_ref() fail {
  expect
    issue(Transaction { ..issue_tx(), reference_inputs: [] }, v.signature_1)
  True
}

test rejects_issue_duplicate_registry_ref() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [registry_ref(), registry_ref()],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_spent_registry() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        inputs: [seed_input(document_seed()), registry_ref()],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_counterfeit_registry() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: Output {
              ..registry_ref().output,
              value: assets.from_asset(other_hash, v.registry_name, 1)
                |> assets.add("", "", ada),
            },
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_registry_address() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: Output {
              ..registry_ref().output,
              address: address.from_script(other_hash),
            },
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_registry_datum() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum {
                ..registry_datum(),
                registry_policy: other_hash,
              },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_registry_deployment() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum { ..registry_datum(), deployment_id: zero32 },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_registry_no_inline() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: Output { ..registry_ref().output, datum: NoDatum },
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_registry_extra_assets() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: Output {
              ..registry_ref().output,
              value: assets.add(
                registry_ref().output.value,
                other_hash,
                #"01",
                1,
              ),
            },
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_suspended_registry() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum {
                ..registry_datum(),
                status: state.RegistrySuspended,
              },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_revoked_registry() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum {
                ..registry_datum(),
                status: state.RegistryRevoked,
              },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_compromised_epoch() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum {
                ..registry_datum(),
                unsafe_through_epoch: state.UnsafeThrough(0),
              },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_issuer_key() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        reference_inputs: [
          Input {
            ..registry_ref(),
            output: registry_out(
              state.RegistryDatum {
                ..registry_datum(),
                document_public_key: zero32,
              },
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_no_issuer() fail {
  expect
    issue(
      Transaction { ..issue_tx(), extra_signatories: [governance] },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_initial_revision() fail {
  expect
    issue(
      Transaction { ..issue_tx(), outputs: [doc_out(next_datum())] },
      v.signature_1,
    )
  True
}

test rejects_issue_nonzero_predecessor() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum {
              ..first_datum(),
              previous_header_digest: v.header_1,
            },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_initial_epoch() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(state.DocumentDatum { ..first_datum(), key_epoch: 1 }),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_altered_commitment() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..first_datum(), commitment: v.commitment_2 },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_document_name() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..first_datum(), document_name: zero32 },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_document_policy() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..first_datum(), document_policy: other_hash },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_registry_identity() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..first_datum(), registry_name: zero32 },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_deployment() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..first_datum(), deployment_id: zero32 },
          ),
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_wrong_address() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          Output {
            ..doc_out(first_datum()),
            address: address.from_script(other_hash),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_missing_state_token() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          Output { ..doc_out(first_datum()), value: assets.from_lovelace(ada) },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_extra_asset() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        outputs: [
          Output {
            ..doc_out(first_datum()),
            value: assets.add(
              doc_out(first_datum()).value,
              other_hash,
              #"01",
              1,
            ),
          },
        ],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_seed_reuse_without_input() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        inputs: [],
        reference_inputs: [registry_ref(), seed_input(document_seed())],
      },
      v.signature_1,
    )
  True
}

test rejects_issue_mixed_mint_burn() fail {
  expect
    issue(
      Transaction {
        ..issue_tx(),
        mint: assets.add(issue_tx().mint, v.document_policy, #"01", -1),
      },
      v.signature_1,
    )
  True
}

test rejects_revise_no_issuer_signer() fail {
  expect
    revise(
      Transaction { ..revise_tx(), extra_signatories: [governance] },
      v.signature_2,
    )
  True
}

test rejects_revise_missing_registry_reference() fail {
  expect
    revise(Transaction { ..revise_tx(), reference_inputs: [] }, v.signature_2)
  True
}

test rejects_revise_skipped_revision() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [doc_out(state.DocumentDatum { ..next_datum(), revision: 3 })],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_repeated_revision() fail {
  expect
    revise(
      Transaction { ..revise_tx(), outputs: [doc_out(first_datum())] },
      v.signature_2,
    )
  True
}

test rejects_revise_wrong_predecessor() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum {
              ..next_datum(),
              previous_header_digest: zero32,
            },
          ),
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_same_commitment() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..next_datum(), commitment: v.commitment_1 },
          ),
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_forged_digest() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(state.DocumentDatum { ..next_datum(), header_digest: zero32 }),
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_revoked_successor() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum {
              ..next_datum(),
              status: state.DocumentRevoked,
            },
          ),
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_diverted_token() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          Output {
            ..doc_out(next_datum()),
            address: address.from_verification_key(v.issuer_wallet),
          },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_duplicate_state_outputs() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(next_datum()),
          Output { ..doc_out(next_datum()), value: assets.from_lovelace(ada) },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_multiple_state_inputs() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        inputs: [
          doc_input(),
          Input {
            ..doc_input(),
            output_reference: registry_ref().output_reference,
          },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_same_credential_other_stake() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(next_datum()),
          Output {
            ..doc_out(next_datum()),
            address: address.with_delegation_key(
              address.from_script(document_hash),
              other_hash,
            ),
            value: assets.from_lovelace(ada),
          },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_reduced_deposit() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          Output {
            ..doc_out(next_datum()),
            value: assets.add(doc_out(next_datum()).value, "", "", -1),
          },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_burn() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        mint: assets.from_asset(v.document_policy, v.document_name, -1),
      },
      v.signature_2,
    )
  True
}

test rejects_revise_other_name_same_policy() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        mint: assets.from_asset(v.document_policy, #"01", 1),
      },
      v.signature_2,
    )
  True
}

test rejects_revise_changed_identity() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          doc_out(
            state.DocumentDatum { ..next_datum(), document_policy: other_hash },
          ),
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_missing_inline_successor() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [Output { ..doc_out(next_datum()), datum: NoDatum }],
      },
      v.signature_2,
    )
  True
}

test rejects_revise_malformed_inline_successor() fail {
  expect
    revise(
      Transaction {
        ..revise_tx(),
        outputs: [
          Output {
            ..doc_out(next_datum()),
            datum: InlineDatum(builtin.constr_data(1, [])),
          },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_bootstrap_wrong_signature() fail {
  expect bootstrap(bootstrap_tx(), v.signature_1)
  True
}

test rejects_issue_wrong_signature() fail {
  expect issue(issue_tx(), v.enrollment_proof)
  True
}

test rejects_revise_wrong_signature() fail {
  expect revise(revise_tx(), v.signature_1)
  True
}

test rejects_revising_revoked_input() fail {
  let revoked = state.DocumentDatum {
    ..first_datum(),
    status: state.DocumentRevoked,
  }
  let spent = Input { ..doc_input(), output: doc_out(revoked) }
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      Some(revoked),
      state.Revise(v.signature_2),
      spent.output_reference,
      Transaction { ..revise_tx(), inputs: [spent] },
    )
  True
}

test rejects_revise_input_without_state_token() fail {
  let output = Output { ..doc_input().output, value: assets.from_lovelace(ada) }
  expect
    revise(
      Transaction { ..revise_tx(), inputs: [Input { ..doc_input(), output }] },
      v.signature_2,
    )
  True
}

test rejects_issue_for_wrong_network() fail {
  expect
    document_mint.document_mint.mint(
      document_seed(),
      document_hash,
      registry_asset(),
      registry_hash,
      v.deployment,
      2,
      state.Issue(v.signature_1),
      v.document_policy,
      issue_tx(),
    )
  True
}

test rejects_bootstrap_wrong_purpose() fail {
  expect
    registry_bootstrap.registry_bootstrap.else(
      registry_seed(),
      registry_hash,
      v.deployment,
      1,
      governance,
      wrong_purpose(),
    )
  True
}

test rejects_registry_wrong_purpose() fail {
  expect
    registry_state.registry_state.else(
      v.deployment,
      1,
      governance,
      wrong_purpose(),
    )
  True
}

test rejects_issue_wrong_purpose() fail {
  expect
    document_mint.document_mint.else(
      document_seed(),
      document_hash,
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      wrong_purpose(),
    )
  True
}

test rejects_revision_wrong_purpose() fail {
  expect
    document_state.document_state.else(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      wrong_purpose(),
    )
  True
}

fn wrong_purpose() -> script_context.ScriptContext {
  script_context.ScriptContext {
    transaction: transaction.placeholder,
    redeemer: builtin.constr_data(0, []),
    info: script_context.Withdrawing(address.Script(other_hash)),
  }
}

test rejects_revision_for_wrong_network() fail {
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      2,
      governance,
      Some(first_datum()),
      state.Revise(v.signature_2),
      doc_input().output_reference,
      revise_tx(),
    )
  True
}

test rejects_revision_under_different_document_identity() fail {
  let alternate = state.DocumentDatum {
    ..first_datum(),
    document_name: v.registry_name,
  }
  let alternate_next = state.DocumentDatum {
    ..next_datum(),
    document_name: v.registry_name,
  }
  let alternate_input = Output {
    ..doc_out(alternate),
    value: assets.from_asset(v.document_policy, v.registry_name, 1)
      |> assets.add("", "", ada),
  }
  let alternate_output = Output {
    ..doc_out(alternate_next),
    value: alternate_input.value,
  }
  expect
    document_state.document_state.spend(
      registry_asset(),
      registry_hash,
      v.deployment,
      1,
      governance,
      Some(alternate),
      state.Revise(v.signature_2),
      doc_input().output_reference,
      Transaction {
        ..revise_tx(),
        inputs: [Input { ..doc_input(), output: alternate_input }],
        outputs: [alternate_output],
      },
    )
  True
}

test rejects_revision_with_stale_issuer_wallet() fail {
  let current = state.RegistryDatum {
    ..registry_datum(),
    registry_revision: 1,
    key_epoch: 1,
    transaction_key_hash: other_hash,
  }
  expect
    revise(
      Transaction {
        ..revise_tx(),
        reference_inputs: [
          Input { ..registry_ref(), output: registry_out(current) },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_revision_with_old_epoch_after_registry_change() fail {
  let current = state.RegistryDatum {
    ..registry_datum(),
    registry_revision: 1,
    key_epoch: 1,
  }
  expect
    revise(
      Transaction {
        ..revise_tx(),
        reference_inputs: [
          Input { ..registry_ref(), output: registry_out(current) },
        ],
      },
      v.signature_2,
    )
  True
}

test rejects_issued_revoked_datum() fail {
  let revoked = state.DocumentDatum {
    ..first_datum(),
    status: state.DocumentRevoked,
  }
  expect
    issue(
      Transaction { ..issue_tx(), outputs: [doc_out(revoked)] },
      v.signature_1,
    )
  True
}

test rejects_issued_wrong_token_quantity() fail {
  let output = doc_out(first_datum())
  let doubled = Output {
    ..output,
    value: assets.add(output.value, v.document_policy, v.document_name, 1),
  }
  expect issue(Transaction { ..issue_tx(), outputs: [doubled] }, v.signature_1)
  True
}

test rejects_bootstrap_zero_deposit() fail {
  let output = Output {
    ..registry_out(registry_datum()),
    value: assets.from_asset(v.registry_policy, v.registry_name, 1),
  }
  expect
    bootstrap(
      Transaction { ..bootstrap_tx(), outputs: [output] },
      v.enrollment_proof,
    )
  True
}

test rejects_bootstrap_short_proof() fail {
  expect bootstrap(bootstrap_tx(), #"ab")
  True
}
