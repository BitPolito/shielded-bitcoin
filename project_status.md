# Shielded Bitcoin — Project Status

> **Status update — November 27, 2026.** **Phase 1 is complete within its structural scope.** Development continues on **`main`**. The first experimental cryptographic suite will be **Jubjub + BLS12-381**, with a Rust/arkworks backend exposed to Python through PyO3. **Baby Jubjub + BN254** will be implemented only after the first suite is complete, for comparative benchmarks. The team has agreed to use **Poseidon for hashes and derivations verified inside the ZK circuit**; where this replaces the paper's HKDF-SHA256 hierarchy, it is an explicit BitPolito deviation that requires a concrete specification and security analysis. Historical PoC findings below are retained as reference material, not adopted automatically as project decisions.

## 1. What the paper specifies and what remains open

The paper provides a reasonably detailed logical protocol, but does not completely specify a concrete cryptographic suite. We must distinguish requirements stated by the paper from implementation choices made by BitPolito.

### 1.1 Requirements stated by the paper

| Component | Paper specification |
|---|---|
| Key hierarchy | HKDF-SHA256 with domain-separated labels |
| Zero-knowledge proof system | Groth16 (Appendix A profile) |
| Publication carrier, Profile A | One OP_RETURN output |
| Serialization | Canonical encoding defined in Appendix A.5 |
| Recommended anchor window | `W = 100`, `K_min = 1` |
| Recommended wallet seed | 32 uniformly random bytes |
| Diversifier | 11 bytes |

### 1.2 Concrete choices still requiring specification

| Component | Required decision / current direction |
|---|---|
| `H_body` | Specify the concrete hash function and domain separation |
| `H_leaf` | Specify the hash function and Merkle-tree parameters |
| Proof backend | **First:** Jubjub + BLS12-381 with Rust/arkworks and PyO3; **later:** Baby Jubjub + BN254 for benchmarks |
| Circuit implementation | Define gadgets and arithmetization; use Poseidon for functions checked in-circuit, as an explicit deviation where the paper specifies HKDF-SHA256 |
| AEAD | Select a concrete construction satisfying the protocol's security requirements |
| Encryption KDF | Specify the key schedule for encryption and recovery |
| Nullifier derivation | Instantiate the required function consistently across the wallet and circuit |
| Encoding | Freeze canonical representations and conventions for the chosen suite |

## 2. Encoding rules

| Element | Encoding rule |
|---|---|
| Fixed-width integers | Little-endian |
| Vector counts | Canonical Bitcoin CompactSize |
| Finite-field elements | Canonical fixed-width representation |
| Curve points | One canonical compressed encoding per selected suite |
| Ciphertexts | Profile-defined fixed lengths |
| Vectors | Elements serialized in increasing index order |

The structural parser currently enforces lengths and canonical CompactSize values. **Curve-point canonicality, subgroup checks and proof validity are not implied by a successful structural parse.**

## 3. Development plan

| Phase | Activity | Goal / status |
|---|---|---|
| 1 | Data model and serialization | **COMPLETE (structural scope):** notes, envelopes, leaves, state models, profiles, structural encoder/decoder |
| 2 | Key derivation | **IN PROGRESS:** recover existing work, implement Jubjub, specify Poseidon derivations and `DiversifyHash`, add ECC tests |
| 3 | Note encryption | Implement recipient encryption and sender-recovery channel |
| 4 | Merkle tree | Implement append operations, roots and Merkle witnesses |
| 5 | Nullifiers | Implement derivation and double-spend prevention |
| 6 | Transfer construction | Build the transfer body and `h_body` |
| 7 | Circuit | Translate the eight Appendix B blocks into constraints |
| 8 | Groth16 | Implement setup, proving and verification |
| 9 | Replay engine | Implement the acceptance pipeline and atomic state updates |
| 10 | Wallet recovery | Decrypt and identify received/sent notes |

## 4. Phase 1 — Data model and serialization

### 4.1 Components and current status

| Component | Status / work completed |
|---|---|
| `Note` | Logical model implemented |
| `TransferEnvelope` (`models/envelope.py`) | **Structurally complete:** immutable envelope, variable arities, `CryptoProfile`-based length validation; cryptographic point checks deferred |
| `NoteLeaf` | Logical model implemented |
| `ReplayState` | Logical model implemented |
| Canonical serializer (`serialization/encoder.py`) | **Structurally complete:** canonical field order, CompactSize, round-trip tests, profile consistency checks |
| Canonical parser (`serialization/decoder.py`) | **Structurally complete:** profile-dependent lengths, canonical CompactSize, vector counts, truncation and trailing-byte rejection; cryptographic validation deferred |
| `models/header.py` | Existing six-byte v1 header retained; the version is **not** used to distinguish benchmark suites |
| `models/crypto_profile.py` | Implemented locally: immutable profile with field sizes and `recovery_ciphertext_size()` |
| `tests/test_crypto_profile.py` | Implemented and tested locally: 128-byte experimental proof profile, encoder/decoder and negative tests |

### 4.2 Project structure

The following shows the Phase 1 files in the local development tree; Phase 2 modules are covered separately in §4.6.

```text
shielded_bitcoin/
├── models/
│   ├── note.py
│   ├── header.py
│   ├── crypto_profile.py
│   ├── envelope.py
│   ├── leaf.py
│   └── replay_state.py
├── serialization/
│   ├── encoder.py
│   └── decoder.py
├── tests/
│   ├── test_models.py
│   ├── test_envelope.py
│   ├── test_crypto_profile.py
│   ├── test_header.py
│   ├── test_replay_state.py
│   └── test_serialization.py
└── main.py
```

### 4.3 Phase objective and completion criteria

The goal is to implement the logical data models and the canonical serializer/parser. Structural completion requires correct field ordering, round-trip behavior, validation of malformed input, canonical vector-count encoding and consistency of field lengths with the selected profile.

**Status as of November 27, 2026: PHASE 1 COMPLETE within its structural scope.** The developer reported passing tests for `Envelope`, profile handling, encoder, decoder and the existing regression suite. An independent end-to-end run against the current GitHub repository has **not** been performed here. Mathematical point decoding, subgroup membership checks, Groth16 proof verification and final AEAD ciphertext sizes remain obligations of subsequent cryptographic phases.

### 4.4 BitPolito implementation decisions already adopted

- **Header v1:** `b"btc\x01\x00\x01"` = `btc` (3 bytes) + version (2-byte little-endian `uint16`) + type `0x01` (1 byte). The six-byte subdivision is a **BitPolito profile choice**, not a byte layout mandated explicitly by the paper.
- **Transfer arity:** `N >= 1`, `M >= 1`; the Python model accepts structurally variable input and output counts, with no fixed maximum yet. This is a **BitPolito choice**, not a universal requirement of the paper. Supported circuit arities must be specified later.
- **Provisional illustrative sizes** from the Appendix A.4 2-input/2-output estimate: nullifier 32 B, `pk_eph` 32 B, `ct_note` 67 B, `ct_out` `64*M + 16` B and Groth16 proof 192 B. The encryption-related sizes are **not finalized**.

### 4.5 Phase 1 closure — November 27, 2026

- **Delivered structural functionality:** immutable `Envelope`, immutable `CryptoProfile`, profile-aware serializer/parser, canonical CompactSize, variable `N`/`M`, and rejection of malformed structural encodings.
- **Current default profile:** illustrative Jubjub + BLS12-381 sizes: nullifier 32 B, compressed point 32 B, `ct_note` 67 B, `ct_out` `64*M + 16` B and compressed proof 192 B. Ciphertext lengths remain provisional pending AEAD design.
- **Tests:** existing tests and the added profile, encoder, decoder and regression tests were reported as passing locally. This does **not** establish that the updated files have been pushed to GitHub.
- **Versioning and workflow:** retain `VERSION = 1`; do not introduce a header-to-suite registry at this stage. Work on **`main` only**, implementing Jubjub + BLS12-381 first and Baby Jubjub + BN254 later. Git branches are development mechanisms, not on-chain consensus identifiers.
- **Deferred to cryptographic integration:** canonical mathematical point decoding, group/subgroup validation, Groth16 proof verification, AEAD validation and operational constraints on supported `N`/`M`.

### 4.6 Phase 2 continuation — existing key-derivation code

The earlier `key-derivation` branch contains `key_derivation/params.py`, `curve.py`, `keys.py`, `address.py`, plus `tests/test_keys.py`, `tests/test_address.py` and `tests/vectors.json`. At the time of inspection, this work had **not** been integrated into `main`; the branches had diverged. The Phase 2 files should be recovered selectively rather than merging an outdated Phase 1 snapshot.

| Module | Observed state | Next action |
|---|---|---|
| `params.py` | Provisional HKDF labels and `TAG_DIVERSIFY`; `POINT_LEN = 33` | Set Jubjub's 32-byte point encoding and define domain tags and Poseidon parameters |
| `curve.py` | `Scalar` uses a provisional secp256k1 order and big-endian encoding; point operations are stubs | Use the actual Jubjub subgroup order, canonical scalar rules and a real curve backend with subgroup validation |
| `keys.py` | HKDF-SHA256 key hierarchy and capability types already modeled | Preserve capability separation; explicitly redesign and test the derivations checked inside the circuit using Poseidon |
| `address.py` | `derive_address`, `derive_pk_d_from_spend` and ownership rule implemented at interface level | Integrate a specified `DiversifyHash` and Jubjub scalar multiplication |
| `tests/test_keys.py` | Tests and vectors correspond to the provisional HKDF/secp256k1 parameter choices | Regenerate and validate vectors only after fixing the final derivation conventions |
| `tests/test_address.py` | Tests skipped while ECC operations remain unimplemented | Enable tests against Jubjub and add invalid-point/subgroup tests |

**PM agreement:** Poseidon for the hash/derivation relationships verified in the circuit; SHA-256 may be used outside the circuit where consistent with the final protocol. **Elligator 2** is only a candidate point-mapping technique relevant to `DiversifyHash`, **not** a KDF. The intended implementation uses **Rust/arkworks and PyO3** for cryptographic operations and circuits, while Python retains the metaprotocol, wallet logic and orchestration. Any departure from a paper-defined primitive must be documented as such.

---

## 5. Cryptographic architecture, prior research and remaining decisions

**Status as of November 27, 2026:** Phase 1 is structurally complete. The PM agreed to implement **Jubjub + BLS12-381 first**, followed by **Baby Jubjub + BN254 only after the first implementation is complete**, to enable comparative benchmarking. Work currently remains on `main`; the old `key-derivation` branch holds Phase 2 source files to import selectively. No complete suite has been validated for production use.

**Selection status:** Jubjub + BLS12-381 is approved for the **first experimental implementation**; Baby Jubjub + BN254 is the **second benchmark candidate**. secp256k1 + BLS12-381 is **not** in the current implementation plan. Findings about `bitsagarob/shielded-btc-probe` below describe that repository and do **not** imply that its construction is secure or fully paper-compliant.

### 5.1 Five concepts needed to evaluate curve choices

- **Note curve:** elliptic curve used for recipient addresses, ephemeral public keys (`pk_eph`) and ECDH shared secrets for note encryption. It need not be the same curve as Groth16's pairing curve.
- **Groth16 curve:** the **pairing-friendly** curve underlying the proof system. It determines proof size and the **circuit field**, whose elements are manipulated natively by the arithmetic constraints.
- **Native vs non-native field:** arithmetic is easier when the note curve's coordinate field coincides with the circuit field. Otherwise modular arithmetic must be emulated using multiple circuit elements, generally increasing constraint complexity.
- **Gadget:** a representation of an operation (e.g. SHA-256, point multiplication or encryption) as circuit constraints. An operation that is cheap in Python or Rust can be expensive **inside a proof**.
- **Canonical encoding:** a unique accepted byte representation of a point or field element. A 32-byte length check alone does **not** establish that the bytes encode a valid point in the required prime-order subgroup.

### 5.2 Three curve architectures considered

The paper does not mandate a specific note curve or Groth16 curve. The following options were evaluated before selecting the first experimental implementation.

| Option | Architecture and rationale | Limitations and consequences |
|---|---|---|
| **A — Jubjub + BLS12-381** | **Jubjub** handles addresses, ECDH and `pk_eph`; **BLS12-381** handles Groth16. Jubjub's coordinate field matches the circuit field, simplifying point gadgets. Zcash Sapling provides a relevant precedent. | Reliable point operations and circuit gadgets are more readily available in native ecosystems than in pure Python. Compressed public keys may be **32 B** and compressed Groth16 proofs **192 B**, matching our illustrative sizes without determining ciphertext formats. **Selected first.** |
| **B — Baby Jubjub + BN254** | **Baby Jubjub** handles note keys and **BN254** handles Groth16. The note curve's coordinate field is native to BN254's circuit field; the Circom ecosystem offers useful experimental components. | BN254's pairing security is commonly estimated below BLS12-381 (approximately **100-bit** security as an indicative estimate, not a guarantee). Compressed points may be **32 B** and compressed Groth16 proofs approximately **128 B**, requiring a different proof-size profile. **Selected second, for later benchmarking.** |
| **C — secp256k1 + BLS12-381** | secp256k1 is familiar from Bitcoin keys and signatures; BLS12-381 remains the Groth16 curve. Widely available ECC libraries could be reused. | secp256k1 arithmetic is **non-native** in the BLS12-381 circuit field, leading to costlier gadgets. SEC1-compressed points are **33 B**; 32-byte x-only representations require additional conventions. BLS12-381 proofs remain **192 B**. **Not in the current plan.** |

**Security:** A note curve with roughly 128-bit classical discrete-log security does not automatically confer 128-bit security on the full protocol. The proof curve, cipher, gadgets, canonical decoding and trusted setup all matter.

**Performance:** A and B avoid much of the non-native point arithmetic required by C. No equivalent benchmark of all options using the **same circuit** has yet been obtained; therefore performance differences must be measured, not inferred from unrelated examples. Cipher and hash gadgets can dominate proving costs.

**Python integration:** Models, wallet logic, serialization, replay and tests remain in Python. ECC operations, Groth16 proving and circuit gadgets need a concrete implementation; basic Python curve libraries do not necessarily include a complete Groth16 prover. The selected direction is Rust/arkworks, wrapped via PyO3.

### 5.3 Findings from `bitsagarob/shielded-btc-probe`

The reference proof of concept is written in **Rust** and uses **arkworks**. Its `PROFILE.md` and the implementation modules `src/keys.rs`, `src/note.rs`, `src/envelope.rs`, `src/circuit.rs`, `src/prover.rs`, `src/poseidon.rs` and `tests/gadget_costs.rs` were previously examined. The following describes **the PoC**, not decisions automatically adopted by BitPolito.

| Component | PoC choice | Relevance / limitation for BitPolito |
|---|---|---|
| **Curves and proof** | Jubjub for note keys/ECDH and BLS12-381 for Groth16; **192-byte** compressed proof | Demonstrates a concrete Rust integration of Option A; does not provide our Python binding or security assurance |
| **Poseidon hashing** | Used for note-related operations, nullifiers, leaves, `H_body` and circuit computations; stated configuration: width 3, rate 2, 8 full rounds, 57 partial rounds, exponent 5 | Circuit-friendly arithmetic, but parameters and domain tags still need explicit specification and review |
| **Key hierarchy** | HKDF-SHA256 for some external derivations; **Poseidon** replaces derivations of `sk_nf`, `vk_in`, `sk_view` inside the circuit | **Deviation from the paper's HKDF-SHA256 key hierarchy**; must not be presented as literal compliance |
| **Scalars** | 32-byte **little-endian** Jubjub scalar encodings; modular reduction for some derivations, low-250-bit extraction for others | The old `key-derivation` branch uses 32-byte **big-endian** scalars and a provisional secp256k1 order; conventions must be reconciled |
| **`DiversifyHash`** | Deterministic Poseidon-based search for a Jubjub point using successive candidates and cofactor handling | A **PoC-specific construction**, not a concrete algorithm mandated by the paper; requires subgroup, encoding and gadget analysis |
| **Recipient ciphertext (`ct_note`)** | Poseidon-based stream/MAC construction producing two ciphertext field elements and one tag: **96 B** | Our provisional format assumes **67 B**. The PoC does not establish key commitment, key privacy and note-opening robustness merely by providing encryption |
| **Sender recovery (`ct_out`)** | ChaCha20-Poly1305 with HKDF-derived key/nonce; **`64*M + 16` B** | Size matches our illustrative model; required security properties still need assessment |
| **Arity** | **2-input/2-output** circuit with dummy-input conventions | Our Python model supports variable counts; the PoC's fixed arity must not become an accidental protocol restriction |
| **Header** | `sbp` magic, one-byte version, one-byte type, one reserved byte | **Not interoperable** with BitPolito's `btc` + 16-bit little-endian version + type header |
| **Groth16 setup** | Produced from a **fixed public seed** | **Insecure by design for real value:** public toxic waste makes forged proofs possible |
| **Extensions** | Additional operator-mediated mint and peg-out functionality | Outside our initial base-transfer scope |

#### Performance reported by the PoC author

The following numbers were reported for the **2→2** circuit on an x86-64 server using a Rust `release` build. They are **not BitPolito measurements**.

| Metric | Reported result |
|---|---:|
| R1CS constraints | **96,039** |
| Proof generation, 1 thread | **9.5–9.8 s** |
| Proof generation, 16 threads | **1.7–1.9 s** |
| Proof verification | **2.5 ms** |
| Proving key size | **56 MB** |
| 2→2 Envelope size without payout | **669 B** |
| 2→2 Envelope estimate in the paper | **610 B** |

According to `PROFILE.md`, the **59-byte** envelope difference comes from two note ciphertexts that are each 29 bytes longer, plus one additional payout byte. The benchmark concerns the PoC **as implemented**, not a fully paper-compliant system.

The PoC author also provides the following **estimates extrapolated from gadget costs**, which must not be mistaken for measured end-to-end runs:

- Replacing three in-circuit Poseidon-based derivations with **HKDF-SHA256**: approximately **792,262 total constraints** (~8.2× baseline), with an estimated **~16 s** of proving on 16 threads.
- Replacing Poseidon note encryption with an illustrative byte-oriented construction: approximately **736,815 total constraints** (~7.7× baseline), **without** thereby establishing the paper's AEAD security properties.
- Combining the principal estimated changes: approximately **1.89 million constraints**, a **~1.1 GB** proving key and **~37 s** estimated proving time on 16 threads.

**Engineering lesson:** operations that are inexpensive outside the circuit may become expensive constraints. The PoC helps identify bottlenecks, but it does not justify replacing cryptographic primitives without specifying and analyzing the resulting scheme.

### 5.4 Remaining decisions — implementation implications

| Decision | What must be specified | Status / guidance |
|---|---|---|
| **Note curve + Groth16 curve** | Groups for note keys/ECDH and proving; determines circuit fields and point representations | **Decided for the first implementation:** Jubjub + BLS12-381. Baby Jubjub + BN254 follows later for benchmarks |
| **Key and proof formats** | Byte widths, canonical encodings, invalid representations | **Phase 1 structural work complete.** Profiles parameterize lengths; mathematical point/subgroup checks belong to the crypto backend |
| **`ScalarFromBytes` / `BytesToField`** | Endianness, out-of-range values, reduction/rejection rules and zero handling | **Open in Phase 2.** Native operations and in-circuit gadgets must agree exactly |
| **Wallet key derivation** | Derive `sk_master`, `sk_spend`, `sk_nf`, `vk_in`, `vk_out`, `sk_view` with fixed domain separation | **Explicit BitPolito deviation:** Poseidon for derivations verified in-circuit rather than the paper's HKDF-SHA256. Specify exactly which edges change and prove consistent outputs |
| **`DiversifyHash`** | Map an 11-byte diversifier to a valid subgroup point `G_d` | **Open.** Evaluate mapping candidates, including applicability of Elligator 2, with subgroup and invalid-input behavior |
| **`H_body`** | Hash canonical transfer-body bytes, excluding the proof, to bind the proof to the transfer | **Open.** SHA-256 or a circuit-friendly construction; fix byte layout and domain separation |
| **`H_leaf` and Merkle hashing** | Hash a note leaf and combine Merkle nodes | **Open.** Poseidon/Poseidon2 candidates; define parameters, tree depth, empty nodes and input encodings |
| **`H_rho`, `H_eph` and nullifier** | Derive note randomness, ephemeral keys and the public spend identifier | **Open.** Domain separation and PRF/binding requirements must be addressed |
| **Recipient encryption (`ct_note`)** | ECDH-based encryption of `(v, d, r_seed)` with ciphertext consistency constraints | **Critical/open.** Must address key privacy, key commitment and note-opening robustness; do not assume conventional AEAD alone suffices |
| **Sender recovery (`ct_out`)** | Recovery under `vk_out`, including KDF, nonce, associated data and authentication | **Open.** Validate construction and provisional `64*M + 16` sizing |
| **Supported circuit arities** | Which `N`/`M` combinations have valid proving/verifying keys | **Open.** Variable Python vectors do not mean Groth16 supports arbitrary circuit arity without additional setup/design |
| **Setup and operational limits** | Setup procedure, proving/verifying keys, payload and resource limits | **Open.** No publicly known setup toxic waste in production; enforce practical payload and carrier limits |

### 5.5 Recommended implementation sequence

1. **Bring the existing Phase 2 sources onto `main` and implement the Jubjub/BLS12-381 backend.** Restore only `key_derivation/` and its tests from the historical branch, without merging stale Phase 1 files.
2. **Implement cryptographic canonicality in the backend:** Jubjub scalar encoding, point decoding and subgroup checks, including negative test vectors. Do not reopen the completed structural data model.
3. **Finish Phase 2:** remove provisional secp256k1 order/endianness; specify and implement Poseidon derivations (clearly identified as a paper deviation), `DiversifyHash` and the ownership relation `pk_d = [sk_view]G_d`.
4. **Design hashes and ciphertexts with circuit costs and security in mind** before implementing Phase 3.
5. **Specify supported Groth16 arities and a secure setup** before claiming an interoperable or production-ready protocol.

### 5.6 Reference sources

- **Shielded Bitcoin: Private Transfers on the Bitcoin L1**, §§5–6, 9, 12–15, 17, 22.1 and Appendices A–B.
- [bitsagarob — PROFILE.md](https://github.com/bitsagarob/shielded-btc-probe/blob/master/PROFILE.md): stated choices and deviations from the paper.
- [bitsagarob — RUNS.md](https://github.com/bitsagarob/shielded-btc-probe/blob/master/RUNS.md): author-reported execution results.
- PoC source code: [keys.rs](https://github.com/bitsagarob/shielded-btc-probe/blob/master/src/keys.rs), [note.rs](https://github.com/bitsagarob/shielded-btc-probe/blob/master/src/note.rs), [circuit.rs](https://github.com/bitsagarob/shielded-btc-probe/blob/master/src/circuit.rs), [prover.rs](https://github.com/bitsagarob/shielded-btc-probe/blob/master/src/prover.rs), [poseidon.rs](https://github.com/bitsagarob/shielded-btc-probe/blob/master/src/poseidon.rs).
- [Zcash Protocol Specification](https://zips.z.cash/protocol/protocol.pdf): Jubjub / Sapling background.
- [EIP-2494](https://eips.ethereum.org/EIPS/eip-2494): Baby Jubjub.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): HKDF.
- [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380): hash-to-curve constructions.
- [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771): AEAD commitment properties.

**Conclusion:** **Phase 1 is complete for data models, structural validation, crypto-profile-dependent widths and serialization.** Cryptographic validity is deliberately deferred to subsequent phases. **Phase 2 is in progress**, prioritizing Jubjub + BLS12-381, followed by Baby Jubjub + BN254 for benchmarking. Any in-circuit Poseidon derivation replacing the paper's HKDF-SHA256 must be specified and analyzed as an explicit protocol deviation.
