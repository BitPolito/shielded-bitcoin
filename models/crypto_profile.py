from dataclasses import dataclass


@dataclass(frozen=True)
class CryptoProfile:
    """
    Defines the structural field sizes of a Shielded Bitcoin
    transfer envelope for a specific cryptographic profile.

    The profile determines serialization and validation rules.
    It does not implement or validate cryptographic primitives.
    """

    name: str
    nullifier_size: int
    point_size: int
    note_ciphertext_size: int
    recovery_item_size: int
    recovery_tag_size: int
    proof_size: int

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("Profile name must be a non-empty string.")

        for field_name in (
            "nullifier_size",
            "point_size",
            "note_ciphertext_size",
            "recovery_item_size",
            "recovery_tag_size",
            "proof_size",
        ):
            value = getattr(self, field_name)

            if type(value) is not int:
                raise TypeError(
                    f"{field_name} must be an integer."
                )

            if value <= 0:
                raise ValueError(
                    f"{field_name} must be positive."
                )

    def recovery_ciphertext_size(self, output_count: int) -> int:
        if type(output_count) is not int:
            raise TypeError("Output count must be an integer.")

        if output_count < 1:
            raise ValueError("Output count must be positive.")

        return (
            self.recovery_item_size * output_count
            + self.recovery_tag_size
        )

# Experimental Jubjub/BLS12-381 profile.
#
# Recipient channel:
# Poseidon SAFE + HtAE.
# Ciphertext: c0 || c1 || Ta || Tc = 128 bytes.
#
# Sender recovery channel:
# HKDF-SHA256 + AES-256-GCM-SIV.
# Recovery record: pk_d || sk_eph = 64 bytes.
# Recovery batch: 64*M + 16 bytes.
#
# Formal security analysis and circuit equivalence
# remain pending.

DEFAULT_PROFILE = CryptoProfile(
    name="jubjub-bls12-381",
    nullifier_size=32,
    point_size=32,
    note_ciphertext_size=128,
    recovery_item_size=64,
    recovery_tag_size=16,
    proof_size=192,
)