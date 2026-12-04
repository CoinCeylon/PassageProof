use cardano/transaction.{OutputReference, Transaction}
use pilot
use state_codec.{RegistryAction, RegistryDatum}

// Pilot registries are immutable. This ABI is reserved for the lifecycle validator.
validator registry_state(
  deployment_id: ByteArray,
  network_magic: Int,
  governance_payment_key_hash: ByteArray,
) {
  spend(
    _datum: Option<RegistryDatum>,
    _redeemer: RegistryAction,
    _own_ref: OutputReference,
    _tx: Transaction,
  ) {
    pilot.registry_spend_disabled(
      deployment_id,
      network_magic,
      governance_payment_key_hash,
    )
  }

  else(_) {
    fail
  }
}
