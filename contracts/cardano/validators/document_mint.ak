use cardano/assets.{PolicyId}
use cardano/transaction.{Transaction}
use pilot
use state_codec.{DocumentMintAction, RegistryAsset, SeedReference}

validator document_mint(
  seed: SeedReference,
  document_validator_hash: ByteArray,
  registry_asset: RegistryAsset,
  registry_validator_hash: ByteArray,
  deployment_id: ByteArray,
  network_magic: Int,
) {
  mint(redeemer: DocumentMintAction, policy: PolicyId, tx: Transaction) {
    pilot.issue(
      seed,
      document_validator_hash,
      registry_asset,
      registry_validator_hash,
      deployment_id,
      network_magic,
      redeemer,
      policy,
      tx,
    )
  }

  else(_) {
    fail
  }
}
