from sbtc import PoseidonHasher

# this is just to check if backend works
# TODO: implement actual tests

for curve in ("bls12_381", "bn254"):
    hasher = PoseidonHasher(curve=curve)

    # Accepts Python ints (or raw 32-byte little-endian buffers)
    digest_int = hasher.hash_int([12345, 67890])
    digest_bytes = hasher.hash([12345, 67890])

    print(f"[{curve} - {hasher.modulus_bit_size} bit] int: {digest_int}")
    print(f"[{curve} - {hasher.modulus_bit_size} bit] hex: {digest_bytes.hex()}")