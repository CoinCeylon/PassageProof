use aiken/crypto.{sha2_256, verify_ed25519_signature}
use aiken/primitive/bytearray as bytes

const max_counter = 9223372036854775807

const max_u32 = 4294967295

const zero32 =
  #"0000000000000000000000000000000000000000000000000000000000000000"

pub type Revision {
  schema: Int,
  network: Int,
  deployment: ByteArray,
  registry_policy: ByteArray,
  registry_name: ByteArray,
  document_policy: ByteArray,
  document_name: ByteArray,
  action: Int,
  revision: Int,
  previous: ByteArray,
  commitment: ByteArray,
  epoch: Int,
}

pub type Enrollment {
  network: Int,
  deployment: ByteArray,
  registry_policy: ByteArray,
  registry_name: ByteArray,
  epoch: Int,
  wallet: ByteArray,
  key: ByteArray,
}

fn fixed(value: ByteArray, width: Int) -> ByteArray {
  expect bytes.length(value) == width
  value
}

fn uint(value: Int, width: Int, max: Int) -> ByteArray {
  expect value >= 0 && value <= max
  bytes.from_int_big_endian(value, width)
}

pub fn revision_bytes(
  h: Revision,
  network: Int,
  deployment: ByteArray,
  prior: Option<ByteArray>,
) -> ByteArray {
  expect h.schema == 1 && h.network == network && h.deployment == deployment
  expect
    if h.action == 1 {
      h.revision == 1 && h.previous == zero32 && prior == None
    } else {
      h.action == 2 && h.revision >= 2 && prior == Some(h.previous)
    }
  #"5061737361676550726f6f663a7265766973696f6e3a763100"
    |> bytes.concat(uint(h.schema, 2, 1))
    |> bytes.concat(uint(h.network, 4, max_u32))
    |> bytes.concat(fixed(h.deployment, 32))
    |> bytes.concat(fixed(h.registry_policy, 28))
    |> bytes.concat(fixed(h.registry_name, 32))
    |> bytes.concat(fixed(h.document_policy, 28))
    |> bytes.concat(fixed(h.document_name, 32))
    |> bytes.concat(uint(h.action, 1, 2))
    |> bytes.concat(uint(h.revision, 8, max_counter))
    |> bytes.concat(fixed(h.previous, 32))
    |> bytes.concat(fixed(h.commitment, 32))
    |> bytes.concat(uint(h.epoch, 8, max_counter))
}

pub fn enrollment_bytes(
  e: Enrollment,
  network: Int,
  deployment: ByteArray,
) -> ByteArray {
  expect e.network == network && e.deployment == deployment
  #"5061737361676550726f6f663a656e726f6c6c3a763100"
    |> bytes.concat(uint(e.network, 4, max_u32))
    |> bytes.concat(fixed(e.deployment, 32))
    |> bytes.concat(fixed(e.registry_policy, 28))
    |> bytes.concat(fixed(e.registry_name, 32))
    |> bytes.concat(uint(e.epoch, 8, max_counter))
    |> bytes.concat(fixed(e.wallet, 28))
    |> bytes.concat(fixed(e.key, 32))
}

pub fn commitment_bytes(
  opening: ByteArray,
  file: ByteArray,
  metadata: ByteArray,
) -> ByteArray {
  #"5061737361676550726f6f663a636f6d6d69743a763100"
    |> bytes.concat(fixed(opening, 32))
    |> bytes.concat(fixed(file, 32))
    |> bytes.concat(fixed(metadata, 32))
}

pub fn asset_bytes(registry: Bool, seed: ByteArray, index: Int) -> ByteArray {
  let domain = if registry {
    #"5061737361676550726f6f663a72656769737472792d69643a763100"
  } else {
    #"5061737361676550726f6f663a646f632d69643a763100"
  }
  domain
    |> bytes.concat(fixed(seed, 32))
    |> bytes.concat(uint(index, 4, max_u32))
}

fn allowed_point_encoding(point: ByteArray) -> Bool {
  let y = bytes.to_int_little_endian(point) % 57896044618658097711785492504343953926634992332820282019728792003956564819968
  y < 57896044618658097711785492504343953926634992332820282019728792003956564819949 && y != 0 && y != 1 && y != 57896044618658097711785492504343953926634992332820282019728792003956564819948 && y != 2707385501144840649318225287225658788936804267575313519463743609750303402022 && y != 55188659117513257062467267217118295137698188065244968500265048394206261417927
}

pub fn verify_digest(
  key: ByteArray,
  digest: ByteArray,
  signature: ByteArray,
) -> Bool {
  // RFC 8032 encoding/scalar bounds and libsodium 1.0.18 small-order y table.
  // Point decoding and the signature equation belong to the native builtin.
  bytes.length(key) == 32 && bytes.length(digest) == 32 && bytes.length(
    signature,
  ) == 64 && allowed_point_encoding(key) && allowed_point_encoding(
    bytes.take(signature, 32),
  ) && bytes.to_int_little_endian(bytes.drop(signature, 32)) < 7237005577332262213973186563042994240857116359379907606001950938285454250989 && verify_ed25519_signature(
    key,
    digest,
    signature,
  )
}

pub fn verify_revision(
  h: Revision,
  network: Int,
  deployment: ByteArray,
  prior: Option<ByteArray>,
  key: ByteArray,
  sig: ByteArray,
) -> Bool {
  verify_digest(
    key,
    sha2_256(revision_bytes(h, network, deployment, prior)),
    sig,
  )
}

pub fn verify_enrollment(
  e: Enrollment,
  network: Int,
  deployment: ByteArray,
  sig: ByteArray,
) -> Bool {
  verify_digest(e.key, sha2_256(enrollment_bytes(e, network, deployment)), sig)
}
