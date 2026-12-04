use cardano/assets.{PolicyId}
use cardano/transaction.{Transaction}
use pilot
use state_codec.{RegistryBootstrapAction, SeedReference}

validator registry_bootstrap(
  seed: SeedReference,
  registry_validator_hash: ByteArray,
  deployment_id: ByteArray,
  network_magic: Int,
  governance_payment_key_hash: ByteArray,
) {
  mint(redeemer: RegistryBootstrapAction, policy: PolicyId, tx: Transaction) {
    pilot.bootstrap(
      seed,
      registry_validator_hash,
      deployment_id,
      network_magic,
      governance_payment_key_hash,
      redeemer,
      policy,
      tx,
    )
  }

  else(_) {
    fail
  }
}
