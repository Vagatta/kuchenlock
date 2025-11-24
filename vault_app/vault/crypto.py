import base64
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEFAULT_KDF_PARAMS = {
    "time_cost": 3,
    "memory_cost": 64 * 1024,
    "parallelism": 2,
    "hash_len": 32,
}


def generate_salt(length: int = 16) -> bytes:
    return os.urandom(length)


def generate_vault_key() -> bytes:
    return os.urandom(32)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(data_str: str) -> bytes:
    return base64.b64decode(data_str.encode("ascii"))


def derive_key(password: str, keyfile_bytes: bytes | None, salt: bytes, params: dict) -> bytes:
    if not isinstance(password, str):
        raise TypeError("password must be str")
    input_bytes = password.encode("utf-8")
    if keyfile_bytes:
        from cryptography.hazmat.primitives import hashes

        digest = hashes.Hash(hashes.SHA256())
        digest.update(keyfile_bytes)
        keyfile_digest = digest.finalize()
        input_bytes += keyfile_digest
    return hash_secret_raw(
        secret=input_bytes,
        salt=salt,
        time_cost=int(params.get("time_cost", DEFAULT_KDF_PARAMS["time_cost"])),
        memory_cost=int(params.get("memory_cost", DEFAULT_KDF_PARAMS["memory_cost"])),
        parallelism=int(params.get("parallelism", DEFAULT_KDF_PARAMS["parallelism"])),
        hash_len=int(params.get("hash_len", DEFAULT_KDF_PARAMS["hash_len"])),
        type=Type.ID,
    )


def encrypt_aes_gcm(key: bytes, plaintext: bytes) -> dict:
    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(iv, plaintext, None)
    tag = ct_with_tag[-16:]
    ciphertext = ct_with_tag[:-16]
    return {
        "iv": b64encode(iv),
        "ciphertext": b64encode(ciphertext),
        "tag": b64encode(tag),
    }


def decrypt_aes_gcm(key: bytes, data: dict) -> bytes:
    iv = b64decode(data["iv"])
    ciphertext = b64decode(data["ciphertext"])
    tag = b64decode(data["tag"])
    ct_with_tag = ciphertext + tag
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ct_with_tag, None)
