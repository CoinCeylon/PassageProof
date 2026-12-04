// Frozen independent oracle projection. Regenerate explicitly, then run aiken fmt.
use aiken/builtin
use cardano/transaction.{OutputReference}
use state_codec as state

test registry_active() {
  let typed = state.RegistryDatum {
    schema_version: 1,
    deployment_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    registry_revision: 0,
    key_epoch: 0,
    document_public_key: #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    transaction_key_hash: #"51515151515151515151515151515151515151515151515151515151",
    status: state.RegistryActive,
    unsafe_through_epoch: state.NoUnsafeEpoch,
  }
  let raw = builtin.constr_data(
    0,
    [
      builtin.i_data(1),
      builtin.b_data(
        #"1111111111111111111111111111111111111111111111111111111111111111",
      ),
      builtin.b_data(
        #"21212121212121212121212121212121212121212121212121212121",
      ),
      builtin.b_data(
        #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
      ),
      builtin.i_data(0),
      builtin.i_data(0),
      builtin.b_data(
        #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      ),
      builtin.b_data(
        #"51515151515151515151515151515151515151515151515151515151",
      ),
      builtin.constr_data(0, []),
      builtin.constr_data(0, []),
    ],
  )
  state.registry_bytes(typed) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c00005820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87980d87980ff" && state.decode_registry(
    raw,
  ) == typed && state.registry_bytes(state.decode_registry(raw)) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c00005820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87980d87980ff"
}

test registry_suspended() {
  let typed = state.RegistryDatum {
    schema_version: 1,
    deployment_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    registry_revision: 9007199254740993,
    key_epoch: 24,
    document_public_key: #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    transaction_key_hash: #"51515151515151515151515151515151515151515151515151515151",
    status: state.RegistrySuspended,
    unsafe_through_epoch: state.UnsafeThrough(0),
  }
  let raw = builtin.constr_data(
    0,
    [
      builtin.i_data(1),
      builtin.b_data(
        #"1111111111111111111111111111111111111111111111111111111111111111",
      ),
      builtin.b_data(
        #"21212121212121212121212121212121212121212121212121212121",
      ),
      builtin.b_data(
        #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
      ),
      builtin.i_data(9007199254740993),
      builtin.i_data(24),
      builtin.b_data(
        #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      ),
      builtin.b_data(
        #"51515151515151515151515151515151515151515151515151515151",
      ),
      builtin.constr_data(1, []),
      builtin.constr_data(1, [builtin.i_data(0)]),
    ],
  )
  state.registry_bytes(typed) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c1b002000000000000118185820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87a80d87a9f00ffff" && state.decode_registry(
    raw,
  ) == typed && state.registry_bytes(state.decode_registry(raw)) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c1b002000000000000118185820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87a80d87a9f00ffff"
}

test registry_revoked() {
  let typed = state.RegistryDatum {
    schema_version: 1,
    deployment_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    registry_revision: 9223372036854775807,
    key_epoch: 9223372036854775807,
    document_public_key: #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    transaction_key_hash: #"51515151515151515151515151515151515151515151515151515151",
    status: state.RegistryRevoked,
    unsafe_through_epoch: state.UnsafeThrough(9223372036854775807),
  }
  let raw = builtin.constr_data(
    0,
    [
      builtin.i_data(1),
      builtin.b_data(
        #"1111111111111111111111111111111111111111111111111111111111111111",
      ),
      builtin.b_data(
        #"21212121212121212121212121212121212121212121212121212121",
      ),
      builtin.b_data(
        #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
      ),
      builtin.i_data(9223372036854775807),
      builtin.i_data(9223372036854775807),
      builtin.b_data(
        #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      ),
      builtin.b_data(
        #"51515151515151515151515151515151515151515151515151515151",
      ),
      builtin.constr_data(2, []),
      builtin.constr_data(1, [builtin.i_data(9223372036854775807)]),
    ],
  )
  state.registry_bytes(typed) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c1b7fffffffffffffff1b7fffffffffffffff5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87b80d87a9f1b7fffffffffffffffffff" && state.decode_registry(
    raw,
  ) == typed && state.registry_bytes(state.decode_registry(raw)) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c1b7fffffffffffffff1b7fffffffffffffff5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a581c51515151515151515151515151515151515151515151515151515151d87b80d87a9f1b7fffffffffffffffffff"
}

test document_active() {
  let typed = state.DocumentDatum {
    schema_version: 1,
    deployment_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    document_policy: #"31313131313131313131313131313131313131313131313131313131",
    document_name: #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
    revision: 1,
    commitment: #"34d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6",
    previous_header_digest: #"0000000000000000000000000000000000000000000000000000000000000000",
    header_digest: #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    key_epoch: 0,
    status: state.DocumentActive,
  }
  let raw = builtin.constr_data(
    0,
    [
      builtin.i_data(1),
      builtin.b_data(
        #"1111111111111111111111111111111111111111111111111111111111111111",
      ),
      builtin.b_data(
        #"21212121212121212121212121212121212121212121212121212121",
      ),
      builtin.b_data(
        #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
      ),
      builtin.b_data(
        #"31313131313131313131313131313131313131313131313131313131",
      ),
      builtin.b_data(
        #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
      ),
      builtin.i_data(1),
      builtin.b_data(
        #"34d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6",
      ),
      builtin.b_data(
        #"0000000000000000000000000000000000000000000000000000000000000000",
      ),
      builtin.b_data(
        #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
      ),
      builtin.i_data(0),
      builtin.constr_data(0, []),
    ],
  )
  state.document_bytes(typed) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c581c31313131313131313131313131313131313131313131313131313131582024b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df801582034d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6582000000000000000000000000000000000000000000000000000000000000000005820eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd5000d87980ff" && state.decode_document(
    raw,
  ) == typed && state.document_bytes(state.decode_document(raw)) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c581c31313131313131313131313131313131313131313131313131313131582024b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df801582034d373d18085042815f4a426106cf2798a822c9ca4306ac19dca4461cd21dca6582000000000000000000000000000000000000000000000000000000000000000005820eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd5000d87980ff"
}

test document_revoked() {
  let typed = state.DocumentDatum {
    schema_version: 1,
    deployment_id: #"1111111111111111111111111111111111111111111111111111111111111111",
    registry_policy: #"21212121212121212121212121212121212121212121212121212121",
    registry_name: #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
    document_policy: #"31313131313131313131313131313131313131313131313131313131",
    document_name: #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
    revision: 9223372036854775807,
    commitment: #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
    previous_header_digest: #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
    header_digest: #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
    key_epoch: 9007199254740993,
    status: state.DocumentRevoked,
  }
  let raw = builtin.constr_data(
    0,
    [
      builtin.i_data(1),
      builtin.b_data(
        #"1111111111111111111111111111111111111111111111111111111111111111",
      ),
      builtin.b_data(
        #"21212121212121212121212121212121212121212121212121212121",
      ),
      builtin.b_data(
        #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
      ),
      builtin.b_data(
        #"31313131313131313131313131313131313131313131313131313131",
      ),
      builtin.b_data(
        #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
      ),
      builtin.i_data(9223372036854775807),
      builtin.b_data(
        #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
      ),
      builtin.b_data(
        #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
      ),
      builtin.b_data(
        #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
      ),
      builtin.i_data(9007199254740993),
      builtin.constr_data(1, []),
    ],
  )
  state.document_bytes(typed) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c581c31313131313131313131313131313131313131313131313131313131582024b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df81b7fffffffffffffff5820ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad05820eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50582014e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd1b0020000000000001d87a80ff" && state.decode_document(
    raw,
  ) == typed && state.document_bytes(state.decode_document(raw)) == #"d8799f0158201111111111111111111111111111111111111111111111111111111111111111581c2121212121212121212121212121212121212121212121212121212158207cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c581c31313131313131313131313131313131313131313131313131313131582024b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df81b7fffffffffffffff5820ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad05820eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50582014e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd1b0020000000000001d87a80ff"
}

test registry_state_rotate() {
  let typed = state.Rotate(
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  let raw = builtin.constr_data(
    0,
    [
      builtin.b_data(
        #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
      ),
    ],
  )
  state.registry_action_bytes(typed) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff" && state.decode_registry_action(
    raw,
  ) == typed && state.registry_action_bytes(state.decode_registry_action(raw)) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff"
}

test registry_state_suspend() {
  let typed = state.Suspend
  let raw = builtin.constr_data(1, [])
  state.registry_action_bytes(typed) == #"d87a80" && state.decode_registry_action(
    raw,
  ) == typed && state.registry_action_bytes(state.decode_registry_action(raw)) == #"d87a80"
}

test registry_state_resume() {
  let typed = state.Resume
  let raw = builtin.constr_data(2, [])
  state.registry_action_bytes(typed) == #"d87b80" && state.decode_registry_action(
    raw,
  ) == typed && state.registry_action_bytes(state.decode_registry_action(raw)) == #"d87b80"
}

test registry_state_markcompromised() {
  let typed = state.MarkCompromised(9223372036854775807)
  let raw = builtin.constr_data(3, [builtin.i_data(9223372036854775807)])
  state.registry_action_bytes(typed) == #"d87c9f1b7fffffffffffffffff" && state.decode_registry_action(
    raw,
  ) == typed && state.registry_action_bytes(state.decode_registry_action(raw)) == #"d87c9f1b7fffffffffffffffff"
}

test registry_state_revoke() {
  let typed = state.RevokeRegistry
  let raw = builtin.constr_data(4, [])
  state.registry_action_bytes(typed) == #"d87d80" && state.decode_registry_action(
    raw,
  ) == typed && state.registry_action_bytes(state.decode_registry_action(raw)) == #"d87d80"
}

test registry_bootstrap_bootstrap() {
  let typed = state.Bootstrap(
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  let raw = builtin.constr_data(
    0,
    [
      builtin.b_data(
        #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
      ),
    ],
  )
  state.registry_bootstrap_bytes(typed) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff" && state.decode_registry_bootstrap(
    raw,
  ) == typed && state.registry_bootstrap_bytes(
    state.decode_registry_bootstrap(raw),
  ) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff"
}

test document_state_revise() {
  let typed = state.Revise(
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  let raw = builtin.constr_data(
    0,
    [
      builtin.b_data(
        #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
      ),
    ],
  )
  state.document_action_bytes(typed) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff" && state.decode_document_action(
    raw,
  ) == typed && state.document_action_bytes(state.decode_document_action(raw)) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff"
}

test document_state_revoke() {
  let typed = state.RevokeDocument
  let raw = builtin.constr_data(1, [])
  state.document_action_bytes(typed) == #"d87a80" && state.decode_document_action(
    raw,
  ) == typed && state.document_action_bytes(state.decode_document_action(raw)) == #"d87a80"
}

test document_mint_issue() {
  let typed = state.Issue(
    #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
  )
  let raw = builtin.constr_data(
    0,
    [
      builtin.b_data(
        #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
      ),
    ],
  )
  state.document_mint_bytes(typed) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff" && state.decode_document_mint(
    raw,
  ) == typed && state.document_mint_bytes(state.decode_document_mint(raw)) == #"d8799f58401fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02ff"
}

test reject_wrong_datum_tag() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      1,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_extra() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
        builtin.i_data(1),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_missing() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_schema() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(2),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_status() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(3, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_status_fields() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, [builtin.i_data(0)]),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unsafe_none_fields() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(0, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unsafe_some_empty() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unsafe_some_wrong_type() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.b_data(#"00")]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unsafe_future() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(25)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unsafe_negative() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(-1)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_epoch_overflow() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(9223372036854775808),
        builtin.b_data(
          #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_registry_key_width() fail {
  let decoded = state.decode_registry(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.i_data(9007199254740993),
        builtin.i_data(24),
        builtin.b_data(#"00"),
        builtin.b_data(
          #"51515151515151515151515151515151515151515151515151515151",
        ),
        builtin.constr_data(1, []),
        builtin.constr_data(1, [builtin.i_data(0)]),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_document_zero_revision() fail {
  let decoded = state.decode_document(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.b_data(
          #"31313131313131313131313131313131313131313131313131313131",
        ),
        builtin.b_data(
          #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
        ),
        builtin.i_data(0),
        builtin.b_data(
          #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
        ),
        builtin.b_data(
          #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
        ),
        builtin.b_data(
          #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
        ),
        builtin.i_data(9007199254740993),
        builtin.constr_data(1, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_document_bad_digest() fail {
  let decoded = state.decode_document(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.b_data(
          #"31313131313131313131313131313131313131313131313131313131",
        ),
        builtin.b_data(
          #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
        ),
        builtin.i_data(9223372036854775807),
        builtin.b_data(
          #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
        ),
        builtin.b_data(
          #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
        ),
        builtin.b_data(#"01"),
        builtin.i_data(9007199254740993),
        builtin.constr_data(1, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_document_unknown_status() fail {
  let decoded = state.decode_document(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.b_data(
          #"31313131313131313131313131313131313131313131313131313131",
        ),
        builtin.b_data(
          #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
        ),
        builtin.i_data(9223372036854775807),
        builtin.b_data(
          #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
        ),
        builtin.b_data(
          #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
        ),
        builtin.b_data(
          #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
        ),
        builtin.i_data(9007199254740993),
        builtin.constr_data(2, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_document_extra() fail {
  let decoded = state.decode_document(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.b_data(
          #"31313131313131313131313131313131313131313131313131313131",
        ),
        builtin.b_data(
          #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
        ),
        builtin.i_data(9223372036854775807),
        builtin.b_data(
          #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
        ),
        builtin.b_data(
          #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
        ),
        builtin.b_data(
          #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
        ),
        builtin.i_data(9007199254740993),
        builtin.constr_data(1, []),
        builtin.i_data(1),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_wrong_field_order() fail {
  let decoded = state.decode_document(
    builtin.constr_data(
      0,
      [
        builtin.i_data(1),
        builtin.b_data(
          #"1111111111111111111111111111111111111111111111111111111111111111",
        ),
        builtin.b_data(
          #"21212121212121212121212121212121212121212121212121212121",
        ),
        builtin.b_data(
          #"7cf84d7d11e95675302a78946b71717bcdef8754f8986b252c84c5212ce2d53c",
        ),
        builtin.b_data(
          #"24b3586823f392a61daaaf41724fda56c4bc4f115820f5f73ca24451462a5df8",
        ),
        builtin.b_data(
          #"31313131313131313131313131313131313131313131313131313131",
        ),
        builtin.i_data(9223372036854775807),
        builtin.b_data(
          #"ec5c2be64ab5bd03a2dcfe6d04f3c1d1b212029b94328695b04cd8cfa222dad0",
        ),
        builtin.b_data(
          #"eeeaa484da84a97807348504a9e17c563001ee0b609370498e524bf94b6cbd50",
        ),
        builtin.b_data(
          #"14e94582ea3d0259bfbb7683cb25589e386a98d92e265748b52a25fed5aba3fd",
        ),
        builtin.i_data(9007199254740993),
        builtin.constr_data(1, []),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_rotate_short() fail {
  let decoded = state.decode_registry_action(
    builtin.constr_data(0, [builtin.b_data(#"00")]),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_rotate_extra() fail {
  let decoded = state.decode_registry_action(
    builtin.constr_data(
      0,
      [
        builtin.b_data(
          #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
        ),
        builtin.i_data(0),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_suspend_extra() fail {
  let decoded = state.decode_registry_action(
    builtin.constr_data(1, [builtin.i_data(0)]),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_unknown_registry_redeemer() fail {
  let decoded = state.decode_registry_action(builtin.constr_data(5, []))
  builtin.serialise_data(decoded) != #""
}

test reject_negative_epoch() fail {
  let decoded = state.decode_registry_action(
    builtin.constr_data(3, [builtin.i_data(-1)]),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_rollover_epoch() fail {
  let decoded = state.decode_registry_action(
    builtin.constr_data(3, [builtin.i_data(9223372036854775808)]),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_bootstrap_wrong_tag() fail {
  let decoded = state.decode_registry_bootstrap(
    builtin.constr_data(
      1,
      [
        builtin.b_data(
          #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
        ),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_revoke_extra() fail {
  let decoded = state.decode_document_action(
    builtin.constr_data(
      1,
      [
        builtin.b_data(
          #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
        ),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_revise_wrong_payload() fail {
  let decoded = state.decode_document_action(
    builtin.constr_data(0, [builtin.i_data(42)]),
  )
  builtin.serialise_data(decoded) != #""
}

test reject_issue_missing() fail {
  let decoded = state.decode_document_mint(builtin.constr_data(0, []))
  builtin.serialise_data(decoded) != #""
}

test reject_issue_wrong_tag() fail {
  let decoded = state.decode_document_mint(
    builtin.constr_data(
      1,
      [
        builtin.b_data(
          #"1fccf699077745a28e4039e924d2bfcbd1be210d900b85980d79aa3d13a53af77c0f9427ef1a6b2ef027791e72091230f64f4e033ad6b1b441ae3a7396ccba02",
        ),
      ],
    ),
  )
  builtin.serialise_data(decoded) != #""
}

test seed_reference_parameter() {
  let typed = state.SeedReference {
    transaction_id: #"6262626262626262626262626262626262626262626262626262626262626262",
    output_index: 4294967295,
  }
  builtin.serialise_data(typed) == #"d8799f582062626262626262626262626262626262626262626262626262626262626262621affffffffff"
}

test registry_asset_parameter() {
  let typed = state.RegistryAsset {
    policy_id: #"5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
    asset_name: #"9191919191919191919191919191919191919191919191919191919191919191",
  }
  builtin.serialise_data(typed) == #"d8799f581c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c58209191919191919191919191919191919191919191919191919191919191919191ff"
}

test seed_parameter_agrees_with_cardano_output_reference() {
  let input = OutputReference {
    transaction_id: #"6262626262626262626262626262626262626262626262626262626262626262",
    output_index: 4294967295,
  }
  let encoded = #"d8799f582062626262626262626262626262626262626262626262626262626262626262621affffffffff"
  builtin.serialise_data(input) == encoded
}
