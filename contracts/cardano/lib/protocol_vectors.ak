// Frozen projection of protocol-v1.json. Regenerate explicitly and verify the diff.
use aiken/crypto.{sha2_256, verify_ed25519_signature}
use protocol

const root = #"1111111111111111111111111111111111111111111111111111111111111111"

const pk = #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const first_digest =
  #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50"

const first_sig =
  #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02"

fn revision_1() -> protocol.Revision {
  protocol.Revision {
    schema: 1,
    network: 1,
    deployment: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    document_policy: #"31313131313131313131313131313131313131313131313131313131",
    document_name: #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
    action: 1,
    revision: 1,
    previous: #"0000000000000000000000000000000000000000000000000000000000000000",
    commitment: #"34d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6",
    epoch: 9007199254740993,
  }
}

test revision_1_golden() {
  let h = revision_1()
  let encoded = protocol.revision_bytes(h, 1, root, None)
  encoded == #"5061737361676550726f6f663a7265766973696f6e3a7631000001000000011111111111111111111111111111111111111111111111111111111111111111212121212121212121212121212121212121212121212121212121217cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c3131313131313131313131313131313131313131313131313131313124b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8010000000000000001000000000000000000000000000000000000000000000000000000000000000034d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca60020000000000001" && sha2_256(
    encoded,
  ) == #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50" && protocol.verify_revision(
    h,
    1,
    root,
    None,
    pk,
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test commitment_1_golden() {
  let encoded = protocol.commitment_bytes(
    #"4141414141414141414141414141414141414141414141414141414141414141",
    #"f188f7ea5e7945301f81fd3f05e136eeb51b2718c5c9b62b49de94dd09246204",
    #"70796fc38b6dc7fcc0339c7ff6befdcbae235d93021dddd4f1ba4c18c200fd36",
  )
  encoded == #"5061737361676550726f6f663a636f6d6d69743a7631004141414141414141414141414141414141414141414141414141414141414141f188f7ea5e7945301f81fd3f05e136eeb51b2718c5c9b62b49de94dd0924620470796fc38b6dc7fcc0339c7ff6befdcbae235d93021dddd4f1ba4c18c200fd36" && sha2_256(
    encoded,
  ) == #"34d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6"
}

fn revision_2() -> protocol.Revision {
  protocol.Revision {
    schema: 1,
    network: 1,
    deployment: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    document_policy: #"31313131313131313131313131313131313131313131313131313131",
    document_name: #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
    action: 2,
    revision: 2,
    previous: #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    commitment: #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
    epoch: 9223372036854775807,
  }
}

test revision_2_golden() {
  let h = revision_2()
  let encoded = protocol.revision_bytes(h, 1, root, Some(first_digest))
  encoded == #"5061737361676550726f6f663a7265766973696f6e3a7631000001000000011111111111111111111111111111111111111111111111111111111111111111212121212121212121212121212121212121212121212121212121217cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c3131313131313131313131313131313131313131313131313131313124b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8020000000000000002eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad07fffffffffffffff" && sha2_256(
    encoded,
  ) == #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd" && protocol.verify_revision(
    h,
    1,
    root,
    Some(first_digest),
    pk,
    #"c85f3b2e83a71ab1ec90500a7e29db6ad262f9b9e8852625b1287eb9e860fba27c89e83963487353c506dd5084cb318f0b196ea7b3531f90dc866894b6ce3f0a",
  )
}

test commitment_2_golden() {
  let encoded = protocol.commitment_bytes(
    #"4242424242424242424242424242424242424242424242424242424242424242",
    #"440f3f0edddea4cb10b6c9a69b3b5cc21d82627d18034606b442250c667aed99",
    #"654234cfca814e99b92db7ad7432ddb25684c8f37c3a328233d6dbe64a1fa8da",
  )
  encoded == #"5061737361676550726f6f663a636f6d6d69743a7631004242424242424242424242424242424242424242424242424242424242424242440f3f0edddea4cb10b6c9a69b3b5cc21d82627d18034606b442250c667aed99654234cfca814e99b92db7ad7432ddb25684c8f37c3a328233d6dbe64a1fa8da" && sha2_256(
    encoded,
  ) == #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0"
}

test document_name_golden() {
  let encoded = protocol.asset_bytes(
    False,
    #"3232323232323232323232323232323232323232323232323232323232323232",
    4294967295,
  )
  encoded == #"5061737361676550726f6f663a646f632d69643a7631003232323232323232323232323232323232323232323232323232323232323232ffffffff" && sha2_256(
    encoded,
  ) == #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8"
}

test registry_name_golden() {
  let encoded = protocol.asset_bytes(
    True,
    #"2222222222222222222222222222222222222222222222222222222222222222",
    0,
  )
  encoded == #"5061737361676550726f6f663a72656769737472792d69643a763100222222222222222222222222222222222222222222222222222222222222222200000000" && sha2_256(
    encoded,
  ) == #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c"
}

fn enrollment_record() -> protocol.Enrollment {
  protocol.Enrollment {
    network: 1,
    deployment: root,
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    epoch: 0,
    wallet: #"51515151515151515151515151515151515151515151515151515151",
    key: pk,
  }
}

test enrollment_golden() {
  let e = enrollment_record()
  let encoded = protocol.enrollment_bytes(e, 1, root)
  encoded == #"5061737361676550726f6f663a656e726f6c6c3a763100000000011111111111111111111111111111111111111111111111111111111111111111212121212121212121212121212121212121212121212121212121217cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c000000000000000051515151515151515151515151515151515151515151515151515151d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" && sha2_256(
    encoded,
  ) == #"d61f32d8403da22a61a695e5ea6d6cd55c5691e66031a341f89021f679f89d61" && protocol.verify_enrollment(
    e,
    1,
    root,
    #"8f4560041fac964d2277edf9afe168f4d46a5c4142340ab9e32e34aae089b89fa7a5ff23a816c4196f70c1774c02165fb0bd777e9111b35c0980589048093c06",
  )
}

test rfc8032_known_answer() {
  verify_ed25519_signature(
    pk,
    #"",
    #"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  )
}

test reject_s_equal_l() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af7edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
  )
}

test raw_s_equal_l() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af7edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_s_greater_l() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af7eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
  )
}

test raw_s_greater_l() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af7eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_noncanonical_key() {
  !protocol.verify_digest(
    #"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_noncanonical_key() {
  let accepted = verify_ed25519_signature(
    #"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_noncanonical_r() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f7c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_noncanonical_r() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f7c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_off_curve_key() {
  !protocol.verify_digest(
    #"0200000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_off_curve_key() {
  let accepted = verify_ed25519_signature(
    #"0200000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_off_curve_r() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"02000000000000000000000000000000000000000000000000000000000000007c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_off_curve_r() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"02000000000000000000000000000000000000000000000000000000000000007c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_identity_key() {
  !protocol.verify_digest(
    #"0100000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_identity_key() {
  let accepted = verify_ed25519_signature(
    #"0100000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_identity_r() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"01000000000000000000000000000000000000000000000000000000000000007c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_identity_r() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"01000000000000000000000000000000000000000000000000000000000000007c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_small_order_key() {
  !protocol.verify_digest(
    #"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_small_order_key() {
  let accepted = verify_ed25519_signature(
    #"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_small_order_r() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc057c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_small_order_r() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc057c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_zero_key() {
  !protocol.verify_digest(
    #"0000000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_zero_key() {
  let accepted = verify_ed25519_signature(
    #"0000000000000000000000000000000000000000000000000000000000000000",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_zero_signature() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
  )
}

test raw_zero_signature() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_truncated_key() {
  !protocol.verify_digest(
    #"5a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_truncated_key() fail {
  verify_ed25519_signature(
    #"5a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test reject_overlong_key() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_overlong_key() fail {
  verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test reject_truncated_signature() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"ccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_truncated_signature() fail {
  verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"ccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test reject_overlong_signature() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba0200",
  )
}

test raw_overlong_signature() fail {
  verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba0200",
  )
}

test reject_wrong_key() {
  !protocol.verify_digest(
    #"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_wrong_key() {
  let accepted = verify_ed25519_signature(
    #"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_wrong_digest() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"d9298a10d1b0735837dc4bd85dac641b0f3cef27a47e5d53a54f2f3f5b2fcffa",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_wrong_digest() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"d9298a10d1b0735837dc4bd85dac641b0f3cef27a47e5d53a54f2f3f5b2fcffa",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_wrong_domain() {
  !protocol.verify_digest(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"d61f32d8403da22a61a695e5ea6d6cd55c5691e66031a341f89021f679f89d61",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
}

test raw_wrong_domain() {
  let accepted = verify_ed25519_signature(
    #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    #"d61f32d8403da22a61a695e5ea6d6cd55c5691e66031a341f89021f679f89d61",
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  trace @"native accepted": accepted
  !accepted
}

test reject_network() fail {
  let h = protocol.Revision { ..revision_1(), network: 2 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_deployment() fail {
  let h = protocol.Revision {
    ..revision_1(),
    deployment: #"3333333333333333333333333333333333333333333333333333333333333333",
  }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_schema() fail {
  let h = protocol.Revision { ..revision_1(), schema: 2 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_action() fail {
  let h = protocol.Revision { ..revision_1(), action: 3 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_revision() fail {
  let h = protocol.Revision { ..revision_1(), revision: 0 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_counter_overflow() fail {
  let h = protocol.Revision { ..revision_1(), epoch: 9223372036854775808 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_negative_epoch() fail {
  let h = protocol.Revision { ..revision_1(), epoch: -1 }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_malformed_field() fail {
  let h = protocol.Revision { ..revision_1(), document_name: #"ab" }
  protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_changed_document() {
  let h = protocol.Revision {
    ..revision_1(),
    document_name: #"3333333333333333333333333333333333333333333333333333333333333333",
  }
  !protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_changed_commitment() {
  let h = protocol.Revision {
    ..revision_1(),
    commitment: #"3333333333333333333333333333333333333333333333333333333333333333",
  }
  !protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_changed_epoch() {
  let h = protocol.Revision { ..revision_1(), epoch: 9007199254740992 }
  !protocol.verify_revision(h, 1, root, None, pk, first_sig)
}

test reject_changed_revision() {
  let h = protocol.Revision { ..revision_2(), revision: 3 }
  !protocol.verify_revision(
    h,
    1,
    root,
    Some(first_digest),
    pk,
    #"c85f3b2e83a71ab1ec90500a7e29db6ad262f9b9e8852625b1287eb9e860fba27c89e83963487353c506dd5084cb318f0b196ea7b3531f90dc866894b6ce3f0a",
  )
}

test reject_wrong_predecessor() fail {
  protocol.verify_revision(revision_2(), 1, root, Some(#"00"), pk, first_sig)
}

test reject_enrollment_substitution() {
  let e = protocol.Enrollment { ..enrollment_record(), epoch: 1 }
  !protocol.verify_enrollment(
    e,
    1,
    root,
    #"8f4560041fac964d2277edf9afe168f4d46a5c4142340ab9e32e34aae089b89fa7a5ff23a816c4196f70c1774c02165fb0bd777e9111b35c0980589048093c06",
  )
}

test reject_wrong_enrollment_domain() {
  !protocol.verify_enrollment(enrollment_record(), 1, root, first_sig)
}
