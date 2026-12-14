# Shielded Bitcoin — Project Status
> **Status update — December 14, 2026.**
> **Phase 1 is structurally complete. Phase 2 and Phase 3
> are functionally implemented.**
>
> Phase 3 implements recipient note encryption,
> authenticated decryption, batched sender recovery,
> and sender-side note reconstruction for the experimental
> Jubjub + BLS12-381 profile.
>
> The recipient channel uses Poseidon-based SAFE and HtAE.
> The sender recovery channel uses HKDF-SHA256 and
> AES-256-GCM-SIV.
>
> Latest confirmed local regression results:
> **571 Python tests passed and 22 Rust tests passed.**
>
> Phase 3 development takes place on `note-encryption`.
> The final implementation checkpoint is ready for commit
> and push.
>
> Formal security analysis, circuit equivalence, replay
> consistency and production readiness remain pending.
> Baby Jubjub + BN254 remains a candidate for subsequent
> comparative benchmarks.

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

### 1.2 Concrete choices and remaining specification work
| Component | Required decision / current direction |
|---|---|
| `H_body` | Specify the concrete hash function and domain separation |
| `H_leaf` | Specify the hash function and Merkle-tree parameters |
| Proof backend | **First:** Jubjub + BLS12-381 with Rust/arkworks and PyO3; **later:** Baby Jubjub + BN254 for benchmarks |
| Circuit implementation | Define gadgets and arithmetization; use Poseidon for functions checked in-circuit, as an explicit deviation where the paper specifies HKDF-SHA256 |
| AEAD | **Functionally implemented:** Poseidon SAFE + HtAE for recipient encryption; AES-256-GCM-SIV for sender recovery. Formal security analysis remains pending. |
| Encryption KDF | **Implemented:** Poseidon-based recipient KDF and HtAE key schedule; HKDF-SHA256 for sender recovery. |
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
## 3. Development plan

| Phase | Activity | Goal / status |
|---|---|---|
| 1 | Data model and serialization | **COMPLETE (structural scope):** notes, envelopes, leaves, state models, profiles and canonical serialization |
| 2 | Key derivation | **FUNCTIONALLY COMPLETE:** wallet capabilities, Poseidon derivations, curve operations and diversified addresses |
| 3 | Note encryption | **FUNCTIONALLY COMPLETE:** recipient encryption, sender recovery and end-to-end integration. Performance analysis pending |
| 4 | Merkle tree | Implement append operations, roots and Merkle witnesses |
| 5 | Nullifiers | Implement derivation and double-spend prevention |
| 6 | Transfer construction | Build the transfer body and `h_body` |
| 7 | Circuit | Translate the eight Appendix B blocks into constraints |
| 8 | Groth16 | Implement setup, proving and verification |
| 9 | Replay engine | Implement the acceptance pipeline and atomic state updates |
| 10 | Wallet recovery | Scan accepted transfers and reconstruct validated received and sent notes |

## 4. Development status
### 4.1 Phase 1 — Data model and serialization
#### 4.1.1 Components and current status
| Component | Status / work completed |
|---|---|
| `Note` | Logical model implemented |
| `TransferEnvelope` (`models/envelope.py`) | **Structurally complete:** immutable envelope, variable arities, `CryptoProfile`-based length validation; cryptographic point checks deferred |
| `NoteLeaf` | Logical model implemented |
| `ReplayState` | Logical model implemented |
| Canonical serializer (`serialization/encoder.py`) | **Structurally complete:** canonical field order, CompactSize, round-trip tests, profile consistency checks |
| Canonical parser (`serialization/decoder.py`) | **Structurally complete:** profile-dependent lengths, canonical CompactSize, vector counts, truncation and trailing-byte rejection; cryptographic validation deferred |
| `models/header.py` | Existing six-byte v1 header retained; the version is **not** used to distinguish benchmark suites |
| `models/crypto_profile.py` | Implemented and pushed in Phase 1: immutable profile with field sizes and `recovery_ciphertext_size()` |
| `tests/test_crypto_profile.py` | Implemented and pushed in Phase 1: 128-byte experimental proof profile, encoder/decoder and negative tests |

#### 4.1.2 Project structure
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

#### 4.1.3 Phase objective and completion criteria
The goal is to implement the logical data models and the canonical serializer/parser. Structural completion requires correct field ordering, round-trip behavior, validation of malformed input, canonical vector-count encoding and consistency of field lengths with the selected profile.

**Status as of November 28, 2026: PHASE 1 COMPLETE within its structural scope.** The Phase 1 changes and updated status document have been pushed to `main`, as reported by the developer. The local regression suite was run after recovering the Phase 2 sources, with **198 passed, 6 skipped** at the latest confirmed checkpoint. An independent end-to-end run of the developer's current local tree has **not** been performed here. Mathematical point decoding, subgroup membership checks, Groth16 proof verification and final AEAD ciphertext sizes remain obligations of subsequent cryptographic phases.

#### 4.1.4 BitPolito implementation decisions already adopted
- **Header v1:** `b"btc\x01\x00\x01"` = `btc` (3 bytes) + version (2-byte little-endian `uint16`) + type `0x01` (1 byte). The six-byte subdivision is a **BitPolito profile choice**, not a byte layout mandated explicitly by the paper.

- **Transfer arity:** `N >= 1`, `M >= 1`; the Python model accepts structurally variable input and output counts, with no fixed maximum yet. This is a **BitPolito choice**, not a universal requirement of the paper. Supported circuit arities must be specified later.

- **Provisional illustrative sizes** from the Appendix A.4 2-input/2-output estimate: nullifier 32 B, `pk_eph` 32 B, `ct_note` 67 B, `ct_out` `64*M + 16` B and Groth16 proof 192 B. The encryption-related sizes are **not finalized**.

#### 4.1.5 Phase 1 closure — November 27, 2026
- **Delivered structural functionality:** immutable `Envelope`, immutable `CryptoProfile`, profile-aware serializer/parser, canonical CompactSize, variable `N`/`M`, and rejection of malformed structural encodings.

- **Current default profile:** illustrative Jubjub + BLS12-381 sizes: nullifier 32 B, compressed point 32 B, `ct_note` 67 B, `ct_out` `64*M + 16` B and compressed proof 192 B. Ciphertext lengths remain provisional pending AEAD design.

- **Tests:** Phase 1 changes were pushed to `main` as reported by the developer; the latest confirmed combined local suite after Phase 2 edits is **198 passed, 6 skipped**. This does not constitute a cryptographic validation of Jubjub points or ZK proofs.

- **Versioning and workflow:** retain `VERSION = 1`; do not introduce a header-to-suite registry at this stage. Work on **`main` only**, implementing Jubjub + BLS12-381 first and Baby Jubjub + BN254 later. Git branches are development mechanisms, not on-chain consensus identifiers.

- **Deferred to cryptographic integration:** canonical mathematical point decoding, group/subgroup validation, Groth16 proof verification, AEAD validation and operational constraints on supported `N`/`M`.

### 4.2 Phase 2 - Key derivation and address management
#### 4.2.1 Phase 2 continuation — existing key-derivation code
The earlier `key-derivation` branch supplied `key_derivation/params.py`, `curve.py`, `keys.py`, `address.py`, plus `tests/test_keys.py` and `tests/test_address.py`. These files were selectively restored into the developer's local `main` from the team repository without merging an outdated Phase 1 snapshot. The legacy `tests/vectors.json` was subsequently removed because it encoded provisional secp256k1/big-endian/HKDF assumptions. The Phase 2 changes are **local and awaiting the next commit/push**, not yet confirmed on remote `main`.

| Module | Observed state | Next action |
|---|---|---|
| `params.py` | Existing HKDF labels and `TAG_DIVERSIFY`; **`POINT_LEN = 32`** adopted for Jubjub compressed points | Finalize Poseidon parameters and domain tags, and connect actual point encoding |
| `curve.py` | `Scalar` now uses **Jubjub subgroup order** `6554484396890773809930967563523245729705921265872317281365359162392183254199` and **32-byte little-endian** encoding; point operations remain stubs | Specify the final `ScalarFromBytes` method (current modular reduction is provisional); add strict canonical decoding if not yet applied; implement group operations and point/subgroup checks in Rust |
| `keys.py` | HKDF-SHA256 key hierarchy and capability types preserved; `derive_sk_nf_bytes`, `derive_vk_in_bytes` and `derive_sk_view` introduced as separate functions, **still using HKDF pending Poseidon** | Specify Poseidon derivations, domain separation and field/byte conversions, then implement consistently in Python/Rust/circuit |
| `address.py` | `derive_address`, `derive_pk_d_from_spend` and ownership rule implemented at interface level | Integrate a specified `DiversifyHash` and Jubjub scalar multiplication |
| `tests/test_keys.py` | Scalar, wallet and capability tests pass with current provisional hierarchy; legacy vector tests removed; little-endian scalar test added | Add verified Jubjub canonical-decode and cross-backend vectors only after derivation conventions are fixed |
| `tests/test_address.py` | **6 tests skipped** while ECC point operations remain unimplemented | Enable tests against Jubjub and add invalid-point/subgroup tests |

#### 4.2.2 Phase 2 implementation checkpoint — November 28, 2026

| Area | Confirmed local result | Remaining work |
|---|---|---|
| Branch workflow | Phase 2 sources selectively restored from `team` / historical `key-derivation` into local `main`; `origin` points to the developer fork, `team` to `BitPolito/shielded-bitcoin` | Commit and push Phase 2 updates to `team/main` after review; no Phase 2 push has been confirmed yet |
| Dependencies | Python `cryptography` package installed to support HKDF-SHA256; imports and tests now run | Record the dependency in project packaging / requirements if not yet committed |
| Scalar parameters | Jubjub prime subgroup order adopted; 32-byte little-endian `Scalar.from_bytes()` / `to_bytes()` used | Finalize reduction vs rejection and separate strict canonical deserialization from key derivation |
| Key hierarchy | Wallet capability separation preserved; three helper functions isolate `sk_nf`, `vk_in`, `sk_view` derivations | Replace provisional HKDF inside these helpers with precisely specified Poseidon operations |
| Legacy vectors | `tests/vectors.json` and obsolete vector assertions removed (old secp256k1/big-endian outputs) | Generate independent Python/Rust/circuit test vectors after the profile is frozen |
| Test checkpoint | **198 passed, 6 skipped**, as reported locally after vector removal | Enable 6 ECC address tests once a real Jubjub backend exists |

**Pending verification:** a subsequent strict `Scalar.from_canonical_bytes()` method and three additional tests were proposed, but their implementation and execution have **not yet been confirmed**. Do not count those tests as passing until the developer verifies them.

**PM agreement:** Poseidon for the hash/derivation relationships verified in the circuit; SHA-256 may be used outside the circuit where consistent with the final protocol. **Elligator 2** is only a candidate point-mapping technique relevant to `DiversifyHash`, **not** a KDF. The intended implementation uses **Rust/arkworks and PyO3** for cryptographic operations and circuits, while Python retains the metaprotocol, wallet logic and orchestration. Any departure from a paper-defined primitive must be documented as such.

#### 4.2.3 Rust backend
**Rust/arkworks and PyO3** are needed to implement **Poseidon** and continue with phase 2. A minimal working setup can be tested by running the following commands from the project's root:
```sh
maturin develop
ls sbtc/*.so          # on Windows: sbtc\*.pyd
python3 -c "from sbtc import _core as m; print(m.ping(), m.add(2, 3), bytes(m.echo_bytes(b'\x01\x02')))"
```
Expected output: `pong from Rust 5 b'\x01\x02'`.

Suggested use: wrapper python files in `sbtc/`

```py
# sbtc/template.py
from . import _core

def echo(data: bytes) -> bytes:
    """Return the same bytes (round trip through Rust)."""
    return bytes(_core.echo_bytes(data))
```

```py
# sbtc/__init__.py
from .template import echo
```

```py
# any file
from sbtc import echo
```
Rust files must be recompiled with `maturin develop` every time they are modified. `maturin develop` is fast but does not optimize. Before benchmarks, use `maturin develop --release` to get the optimized executables.

---

#### 4.2.4 Curve implementation
|Module|Goal|Note|
|---|---|---|
|edwards.rs|implementation of curve operations and point encoding / decoding|the module contains a generic definition for Twisted Edwards curves with possibility to select the desired curve (Jubjub/BabyJubjub)|
|curve.py|python wrapper for curve operations|possibility to select profile (bls12-381 / bn254)|

#### 4.2.5 Poseidon implementation
|Module|Goal|Note|
|---|---|---|
|poseidon.rs|implementation of Poseidon hashing|the module contains a generic definition for Poseidon hasher with possibility to select the desired field (bls12-381 / bn254) |
|poseidon.py|python wrapper for Poseidon|possibility to select profile (bls12-381 / bn254)|

Additional notes:
- **Poseidon inputs** should be in chunks of at most 31 bytes (248 bits) because 32 byte chunks would be greater than the prime modulus p for both profiles (255 bits for bls12-381 and 254 for bn254). Arbitrary 32-byte (256-bit) inputs can exceed p and wrap around modulo p, mapping distinct byte strings (x and x + p) to the same field element. Restricting each chunk to 31 bytes (248 bits < p) ensures a strictly injective embedding with zero collision risk from modular reduction. `pack31()`, `pack_fixed()` and `pack_bytes()` functions from `poseidon.py` can be used to pass valid field elements.
- **Domain tag** should be passed to Poseidon as first input to partition each protocol context into an independent state trajectory before any user-controlled or variable-length inputs are processed. Placing the tag after variable inputs would allow crafted payloads to align across different contexts and produce cross-domain collisions.
Additionaly, to ensure the Domain Tag is a valid field element, it should be parsed using `domain_tag(tag)` function from `keys.py` before passing it to Poseidon.

#### 4.2.6 Key and address implementation
|Module|Goal|Note|
|---|---|---|
|keys.py|wallet management and key derivation| sk_nf, vk_in, sk_view are now computed using Poseidon as per previous implementation decision|
|address.py|definition of Address (d, pk_d), with diversifier generation and public key derivation |possibility to select profile (bls12-381 / bn254); TODO: check if secure random generator is needed for diversifier generation|


#### 4.2.7 Phase 2 closure - December 11, 2026
All modules needed for key derivation and address management have been implemented, with support for 2 different profiles (bls12-381 - Jubjub / bn254 - BabyJubjub). The protocol is not supposed to switch from one profile to another during execution, attempting to do so might lead to undefined behaviour. The profile should only be changed for benchmarks and should be fixed for final protocol.

It is now possible to implement ECDH in note encryption module using `point_mul()` from `curve.py` and addresses and key derived from `address.py` and `keys.py` and continue with phase 3
 
### 4.3 Phase 3 — Note encryption

#### 4.3.1 Objective and scope

Phase 3 implements the two encrypted channels described
in Sections 12.1 and 12.2 of the Shielded Bitcoin paper:

- Recipient encryption, allowing the recipient to recover
  received notes using `vk_in`.
- Sender recovery, allowing the sender to reconstruct
  outgoing payment history using `vk_out`.

The first implementation targets the experimental
Jubjub + BLS12-381 profile.

Python handles data models, serialization and protocol
orchestration. Rust, arkworks and PyO3 provide the
circuit-oriented cryptographic primitives.

Sender recovery uses the Python `cryptography` library.

#### 4.3.2 Implemented components

| Component | Implementation | Status |
|---|---|---|
| Note plaintext | `note_encryption/plaintext.py` | Complete |
| SAFE authenticated encryption | `rust/src/safe.rs`, `sbtc/safe.py` | Complete |
| HtAE construction | `rust/src/htae.rs`, `sbtc/htae.py` | Complete |
| Associated data | `note_encryption/associated_data.py` | Complete |
| Note seed derivation | `rust/src/note_derivation.rs`, `note_encryption/derivation.py` | Complete |
| ECDH | `note_encryption/ecdh.py` | Complete |
| Recipient KDF | `rust/src/note_kdf.rs`, `note_encryption/kdf.py` | Complete |
| Recipient encryption/decryption | `note_encryption/recipient.py` | Complete |
| Sender recovery | `note_encryption/sender_recovery.py` | Complete |
| CryptoProfile integration | `models/crypto_profile.py` | Complete |
| End-to-end integration | `tests/test_note_encryption_e2e.py` | Complete |
| Performance analysis | Dedicated benchmark suite | Pending |

Completion in this table refers to functional implementation,
not formal cryptographic security validation.

#### 4.3.3 Project structure

```text
note_encryption/
├── __init__.py
├── plaintext.py
├── associated_data.py
├── derivation.py
├── ecdh.py
├── kdf.py
├── recipient.py
└── sender_recovery.py

sbtc/
├── safe.py
└── htae.py

rust/src/
├── safe.rs
├── htae.rs
├── note_derivation.rs
├── note_kdf.rs
└── lib.rs
```

The Phase 3 modules reuse the existing Phase 2 key
hierarchy, address derivation and elliptic-curve backend.

#### 4.3.4 Recipient encryption construction

The recipient plaintext is encoded as:

`v || d || rseed`

| Field | Size |
|---|---:|
| Value (`uint64`, little-endian) | 8 B |
| Diversifier | 11 B |
| Note seed | 32 B |
| Total plaintext | 51 B |

The plaintext is injectively packed into two BLS12-381
scalar-field elements using 31-byte and 20-byte chunks,
with canonical zero padding.

The selected Poseidon configuration is:

| Parameter | Value |
|---|---|
| Field | BLS12-381 Fr |
| State width | 3 |
| Rate | 2 |
| Capacity | 1 |
| Full rounds | 8 |
| Partial rounds | 57 |
| S-box exponent | 5 |

The recipient encryption pipeline consists of:

1. Derive rho and the ephemeral scalar from rseed.
2. Derive the ephemeral public key using DiversifyHash.
3. Compute the ECDH shared point.
4. Derive the recipient encryption key using Poseidon.
5. Derive the public nonce and associated data.
6. Apply the HtAE key schedule.
7. Encrypt the note using SAFE.
8. Append the authentication and commitment tags.

The recipient ciphertext is:

`ct_note = c0 || c1 || Ta || Tc`

Each component occupies 32 bytes, resulting in a total
recipient ciphertext size of 128 bytes.

Associated data binds the profile identifier, the
coordinates of the ephemeral public key, and the
output index.

The nonce is deterministically derived from the same
public context using a separate domain.

The recipient decryptor verifies both HtAE tags,
decodes the plaintext, and checks consistency between
the recovered note seed, diversifier, ephemeral scalar
and published ephemeral public key.

Replay-assigned Merkle leaf verification is deferred
to subsequent protocol phases.

The rationale and original SAFE/HtAE design decisions
are documented in:

[Shielded Bitcoin — SAFE and HtAE decisions](Shielded_Bitcoin_Decisioni_SAFE_HtAE.pdf)

#### 4.3.5 Sender recovery construction

The sender recovery channel follows Sections 12.2 and
16.2 of the paper.

Each recovery record contains:

`pk_d || sk_eph`

Both fields occupy 32 bytes, resulting in a 64-byte
record.

The recovery plaintext is the ordered concatenation
of all M recovery records.

A SHA-256 batch-binding digest commits to:

- A dedicated domain separator.
- The canonical CompactSize output count.
- The ordered ephemeral public key vector.
- The ordered recipient ciphertext vector.

The digest is used as the HKDF-SHA256 salt and as
associated data for the recovery AEAD.

The HKDF input key material is the 32-byte outgoing
viewing key `vk_out`.

The key schedule produces 44 bytes:

- First 32 bytes: AES-256-GCM-SIV key.
- Remaining 12 bytes: nonce.

AES-256-GCM-SIV encrypts the entire recovery batch
with one 16-byte authentication tag.

The recovery ciphertext size is:

`64*M + 16` bytes.

Sender-side reconstruction performs:

1. Recovery batch authentication.
2. Canonical point and scalar validation.
3. ECDH shared secret reconstruction.
4. Recipient key derivation.
5. HtAE authenticated decryption.
6. Note seed and ephemeral scalar consistency checks.
7. Ephemeral public key consistency checks.
8. Recipient address reconstruction.

The recovery API follows an all-or-nothing policy:
if any record fails reconstruction, no partial batch
is returned.

Recovered outgoing notes do not establish spend
authority or replay validity.

AES-GCM-SIV was selected for its standardized
authenticated encryption construction, variable-length
plaintext support and nonce-misuse resistance.

Key privacy and context commitment of the complete
sender recovery construction remain subject to
formal security analysis.

#### 4.3.6 Concrete ciphertext and envelope sizes

| Field | Size |
|---|---:|
| Header | 6 B |
| Anchor height | 4 B |
| Input/output counts | CompactSize |
| Nullifier | 32 B per input |
| Ephemeral public key | 32 B per output |
| Recipient ciphertext | 128 B per output |
| Sender recovery record | 64 B per output |
| Sender recovery tag | 16 B per batch |
| Groth16 proof | 192 B |

For input and output counts below 253:

`EnvelopeSize(N, M) = 220 + 32*N + 224*M`

| Arity | Serialized envelope size |
|---|---:|
| 1 input / 1 output | 476 B |
| 2 inputs / 2 outputs | 732 B |
| 3 inputs / 5 outputs | 1436 B |

The 2-input/2-output envelope is 122 bytes larger
than the paper's illustrative 610-byte estimate.

This difference results from replacing the illustrative
67-byte recipient ciphertext with the implemented
128-byte HtAE ciphertext.

Variable arities remain supported at the structural
and encryption layers.

The concrete supported Groth16 arities and Bitcoin
carrier limits remain to be specified.

The experimental format is not backward-compatible
with the earlier 67-byte recipient ciphertext format.

#### 4.3.7 Testing and validation

The Phase 3 test suite covers:

- Canonical plaintext and field encoding.
- Invalid point and scalar rejection.
- SAFE and HtAE authenticated encryption.
- Known-answer vectors.
- Note seed and ephemeral scalar derivation.
- ECDH correctness.
- Key derivation and domain separation.
- Authentication tag tampering.
- Recipient plaintext consistency.
- Recovery batch encoding and authentication.
- Batch-binding digest and output ordering.
- Compensated recovery record manipulation.
- Variable input/output arities.
- End-to-end wallet restoration after serialization.

Latest confirmed local test results:

| Test suite | Result |
|---|---:|
| Python | 571 passed |
| Rust | 22 passed |

Development environment:

- Python 3.13.18.
- PyO3 0.23.
- arkworks 0.4.
- dusk-safe 0.4.0.
- cryptography 51.0.1 (tested version).
- cryptography >= 42.0.0 (declared dependency).

End-to-end tests use structural placeholders for
nullifiers and Groth16 proofs.

Passing tests establish functional correctness for
the tested cases, not a proof of cryptographic security.

#### 4.3.8 Remaining security and integration obligations

- Formal analysis of the concrete SAFE/HtAE composition.
- Recipient key privacy and note-opening robustness.
- Security analysis of the dependency between rseed,
  ephemeral scalar and encrypted plaintext.
- Sender recovery key privacy and context commitment.
- Review of Poseidon input encoding and scalar derivation.
- Constant-time behavior and secret-memory management.
- Equivalence between native cryptographic operations
  and future Groth16 circuit constraints.
- Merkle leaf verification and replay integration.
- Production protocol versioning and operational limits.

#### 4.3.9 Phase 3 closure — December 14, 2026

Phase 3 is functionally complete for the experimental
Jubjub + BLS12-381 profile.

Recipient encryption and sender recovery have been
integrated with the canonical envelope serializer.

The final regression suite passes all 571 Python tests
and 22 Rust tests, as confirmed by the developer.

The implementation is ready for its final checkpoint
commit on the `note-encryption` branch.

The remaining Phase 3.21 activities are:

1. Push the completed implementation and documentation.
2. Measure performance using Rust debug and release builds.

No architectural refactoring or cryptographic
optimization is planned at this stage.

## 5. Cryptographic architecture, prior research and remaining decisions
> **Historical context:** the architectural analysis below
> was originally prepared in November 2026. Implementation
> status and provisional ciphertext sizes have since been
> superseded by the Phase 2 and Phase 3 checkpoints in
> Sections 4.2.7 and 4.3.

**Status as of November 28, 2026:** Phase 1 is structurally complete. The PM agreed to implement **Jubjub + BLS12-381 first**, followed by **Baby Jubjub + BN254 only after the first implementation is complete**, to enable comparative benchmarking. Work remains on a single `main` development branch; the relevant Phase 2 sources have been imported into local `main` and are awaiting commit/push. No complete suite has been validated for production use.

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
| **Scalars** | 32-byte **little-endian** Jubjub scalar encodings; modular reduction for some derivations, low-250-bit extraction for others | The historical `key-derivation` branch used 32-byte **big-endian** scalars and a provisional secp256k1 order; local `main` now uses the Jubjub subgroup order and little-endian scalars, while the final scalar-from-bytes rule remains provisional |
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
| **`ScalarFromBytes` / `BytesToField`** | Endianness, out-of-range values, reduction/rejection rules and zero handling | **Partially addressed in Phase 2:** 32-byte little-endian scalar encoding and Jubjub subgroup order adopted. Strict canonical decoding, unbiased scalar derivation, out-of-range handling and `BytesToField` rules must still be finalized and cross-checked against Rust |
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
1. **Continue on local `main` after selectively importing the Phase 2 files.** Jubjub scalar order and little-endian encoding are adopted; next, finalize scalar conversion and integrate the Rust/arkworks Jubjub backend without merging stale Phase 1 files.

2. **Implement cryptographic canonicality in the backend:** Jubjub scalar encoding, point decoding and subgroup checks, including negative test vectors. Do not reopen the completed structural data model.

3. **Finish Phase 2:** the provisional secp256k1 order/big-endian encoding have been replaced locally; now specify and implement Poseidon derivations (a documented paper deviation), `DiversifyHash` and ownership `pk_d = [sk_view]G_d`.

4. **Design hashes and ciphertexts with circuit costs and security in mind** before implementing Phase 3.

5. **Specify supported Groth16 arities and a secure setup** before claiming an interoperable or production-ready protocol.

### 5.6 Reference sources
- **Shielded Bitcoin: Private Transfers on the Bitcoin L1**, §§5–6, 9, 12–15, 17, 22.1 and Appendices A–B.

- [bitsagarob — PROFILE.md](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/PROFILE.md): stated choices and deviations from the paper.

- [bitsagarob — RUNS.md](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/RUNS.md): author-reported execution results.

- PoC source code: [keys.rs](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/src/keys.rs), [note.rs](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/src/note.rs), [circuit.rs](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/src/circuit.rs), [prover.rs](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/src/prover.rs), [poseidon.rs](https\://github.com/bitsagarob/shielded-btc-probe/blob/master/src/poseidon.rs).

- [Zcash Protocol Specification](https\://zips.z.cash/protocol/protocol.pdf): Jubjub / Sapling background.

- [EIP-2494](https\://eips.ethereum.org/EIPS/eip-2494): Baby Jubjub.

- [RFC 5869](https\://www.rfc-editor.org/rfc/rfc5869): HKDF.

- [RFC 9380](https\://www.rfc-editor.org/rfc/rfc9380): hash-to-curve constructions.

- [RFC 9771](https\://www.rfc-editor.org/rfc/rfc9771): AEAD commitment properties.

- [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452):
  AES-GCM-SIV authenticated encryption.
  
**Conclusion:** Phases 1, 2 and 3 are functionally
complete within their respective implementation scopes.

The experimental Jubjub + BLS12-381 profile provides
canonical structural serialization, wallet key
derivation, recipient note encryption and sender
recovery.

The latest local regression suite passes 571 Python
tests and 22 Rust tests.

Performance analysis is the remaining Phase 3.21
activity before proceeding to Phase 4 — Merkle tree.

Formal security validation and production readiness
have not yet been established.