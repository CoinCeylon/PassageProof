use cardano/transaction.{OutputReference, Transaction}
use lifecycle
use state_codec.{RegistryAction, RegistryDatum}

validator lifecycle_registry_state(
  deployment_id: ByteArray,
  network_magic: Int,
  governance_payment_key_hash: ByteArray,
) {
  spend(
    datum: Option<RegistryDatum>,
    redeemer: RegistryAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(value) = datum
    let raw: Data = value
    lifecycle.registry_spend(
      deployment_id,
      network_magic,
      governance_payment_key_hash,
      Some(raw),
      redeemer,
      own_ref,
      tx,
    )
  }

  else(_) {
    fail
  }
}
