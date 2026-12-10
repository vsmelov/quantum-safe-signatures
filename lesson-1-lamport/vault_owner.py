"""Owner's side of SimplestQuantumSafeVault: make the keys and sign a withdrawal.
Everything here runs off-chain, on the owner's machine. Only the standard library."""
import hashlib
import secrets

KEY_SIZE = 256  # one secret per bit of a SHA-256 hash
SECRET_SIZE = 32  # bytes in one secret


def sha256(data: bytes) -> bytes:
    """SHA-256 hash: any bytes in, 32 bytes out."""
    return hashlib.sha256(data).digest()


def random_secret() -> bytes:
    """32 random bytes from the operating system's secure generator.
    Not the `random` module: its output can be predicted."""
    return secrets.token_bytes(SECRET_SIZE)


def generate_keys() -> tuple[list[bytes], list[bytes], list[bytes], list[bytes]]:
    """Returns the secret key (two lists, owner only) and the public key (two lists, published)."""
    # 256 random secrets for "bit is 0" and 256 for "bit is 1": the secret key
    secret_key_0 = [random_secret() for i in range(KEY_SIZE)]
    secret_key_1 = [random_secret() for i in range(KEY_SIZE)]
    # the hash of every secret: the public key, it goes into the contract
    public_key_0 = [sha256(secret) for secret in secret_key_0]
    public_key_1 = [sha256(secret) for secret in secret_key_1]
    return secret_key_0, secret_key_1, public_key_0, public_key_1


def message_hash(recipient_address: bytes) -> int:
    """SHA-256 of the recipient's address, as a 256-bit number."""
    return int.from_bytes(sha256(recipient_address), "big")


def sign(secret_key_0: list[bytes], secret_key_1: list[bytes], hash_bits: int) -> list[bytes]:
    """Reveals one secret per bit of the message hash. The result is the signature."""
    signature = []
    for i in range(KEY_SIZE):
        # bit i of the message hash, from the left
        bit = (hash_bits >> (255 - i)) & 1
        if bit == 0:
            signature.append(secret_key_0[i])
        else:
            signature.append(secret_key_1[i])
    return signature
