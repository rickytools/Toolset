#!/usr/bin/env python3
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# >>> SET THE SAME PASSWORD YOU USED IN encode.py <<<
PASSWORD = "changeme"   # <-- must match encode.py exactly

PBKDF2_ITERATIONS = 100_000
KEY_LENGTH = 32
SALT_LENGTH = 16
NONCE_LENGTH = 12


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a symmetric key from a text password and salt using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def decrypt(blob: bytes, password: str) -> str:
    """
    Decrypt salt||nonce||ciphertext||tag produced by encrypt() in encode.py.
    """
    if len(blob) < SALT_LENGTH + NONCE_LENGTH + 16:
        raise ValueError("Ciphertext blob too short or corrupted.")

    salt = blob[:SALT_LENGTH]
    nonce = blob[SALT_LENGTH:SALT_LENGTH + NONCE_LENGTH]
    ciphertext = blob[SALT_LENGTH + NONCE_LENGTH:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data=None)

    return plaintext_bytes.decode("utf-8", errors="replace")


def main():
    # Read base64 data from tools.txt
    with open("tools.txt", "r", encoding="utf-8") as f:
        b64 = f.read().strip()

    blob = base64.b64decode(b64.encode("ascii"))
    plaintext = decrypt(blob, PASSWORD)

    with open("tools_decoded.txt", "w", encoding="utf-8") as out:
        out.write(plaintext)

    print("Decrypted tools.txt into tools_decoded.txt using AES-256-GCM.")


if __name__ == "__main__":
    main()
