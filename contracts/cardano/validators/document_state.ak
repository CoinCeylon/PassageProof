use cardano/transaction.{OutputReference, Transaction}
use pilot
use state_codec.{DocumentAction, DocumentDatum, RegistryAsset}

validator document_state(
  registry_asset: RegistryAsset,
  registry_validator_hash: ByteArray,
  deployment_id: ByteArray,
  network_magic: Int,
  governance_payment_key_hash: ByteArray,
) {
  spend(
    datum: Option<DocumentDatum>,
    redeemer: DocumentAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(value) = datum
    let raw: Data = value
    pilot.revise(
      registry_asset,
      registry_validator_hash,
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
