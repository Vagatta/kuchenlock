import json
import hashlib
from pathlib import Path

from .crypto import (
    DEFAULT_KDF_PARAMS,
    b64decode,
    b64encode,
    decrypt_aes_gcm,
    derive_key,
    encrypt_aes_gcm,
    generate_salt,
    generate_vault_key,
)


class VaultError(Exception):
    pass


class VaultAuthenticationError(VaultError):
    pass


MAGIC = "MYVAULT1"
VERSION = 1


def create_new_vault(file_path: str | Path, password: str, keyfile_bytes: bytes | None = None) -> dict:
    path = Path(file_path)
    salt = generate_salt()
    kdf_params = DEFAULT_KDF_PARAMS.copy()
    master_key = derive_key(password, keyfile_bytes, salt, kdf_params)
    vault_key = generate_vault_key()

    vault_key_section = encrypt_aes_gcm(master_key, vault_key)

    entries: list[dict] = []
    data_plain = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
    data_section = encrypt_aes_gcm(vault_key, data_plain)

    kdf_json = {
        "name": "argon2id",
        "salt": b64encode(salt),
        "time_cost": kdf_params["time_cost"],
        "memory_cost": kdf_params["memory_cost"],
        "parallelism": kdf_params["parallelism"],
        "hash_len": kdf_params["hash_len"],
    }

    file_json = {
        "magic": MAGIC,
        "version": VERSION,
        "kdf": kdf_json,
        "cipher": "AES-256-GCM",
        "vault_key": vault_key_section,
        "data": data_section,
    }

    path.write_text(json.dumps(file_json, ensure_ascii=False, indent=2), encoding="utf-8")

    state = {
        "file_path": str(path),
        "vault_key": vault_key,
        "entries": entries,
        "file_json": file_json,
    }
    return state


def _normalize_sq_answer(answer: str) -> str:
    """Normaliza la respuesta de seguridad para que sea menos sensible a la forma de escribirla.

    - Quita espacios sobrantes al principio y final.
    - Colapsa espacios múltiples internos a uno solo.
    - Convierte todo a minúsculas.
    """

    if not isinstance(answer, str):
        return ""
    # strip + colapsar espacios internos
    compact = " ".join(answer.strip().split())
    return compact.lower()


def _normalize_email(email: str) -> str:
    if not isinstance(email, str):
        return ""
    return (email or "").strip().lower()


def _hash_email(email: str) -> str:
    normalized = _normalize_email(email)
    if not normalized:
        return ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def migrate_recovery_email_to_hash(file_path: str | Path) -> None:
    """Migra una bóveda existente reemplazando recovery_sq.email por email_hash.

    Solo actúa si existe el bloque recovery_sq, contiene un email en claro y aún
    no tiene email_hash. Si algo falla, no lanza excepción.
    """

    try:
        path = Path(file_path)
        if not path.exists():
            return
        text = path.read_text(encoding="utf-8")
        file_json = json.loads(text)
    except Exception:
        return

    recovery_json = file_json.get("recovery_sq")
    if not isinstance(recovery_json, dict):
        return

    if recovery_json.get("email_hash"):
        # ya migrado
        return

    email_legacy = (recovery_json.get("email") or "").strip()
    email_hash = _hash_email(email_legacy)
    if not email_hash:
        return

    recovery_json["email_hash"] = email_hash
    # eliminar email en claro
    if "email" in recovery_json:
        del recovery_json["email"]

    try:
        path.write_text(json.dumps(file_json, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        # si no se puede escribir, ignoramos silenciosamente
        return


def recover_with_security_question(
    file_path: str | Path,
    email: str,
    answer: str,
    new_password: str,
    keyfile_bytes: bytes | None = None,
) -> dict:
    """Recupera la bóveda usando una pregunta secreta y email de recuperación.

    Requiere que la bóveda tenga configurado un bloque "recovery_sq".
    """

    path = Path(file_path)
    text = path.read_text(encoding="utf-8")
    file_json = json.loads(text)

    magic = file_json.get("magic")
    if magic != MAGIC:
        raise VaultError("Formato de bóveda desconocido.")

    recovery_json = file_json.get("recovery_sq")
    if not recovery_json:
        raise VaultError("La bóveda no tiene pregunta de seguridad configurada.")

    stored_email_hash = (recovery_json.get("email_hash") or "").strip()
    stored_email_legacy = (recovery_json.get("email") or "").strip().lower()
    email_input_norm = _normalize_email(email)

    if stored_email_hash:
        input_hash = _hash_email(email_input_norm)
        if not input_hash or input_hash != stored_email_hash:
            raise VaultAuthenticationError("El email de recuperación no coincide.")
    elif stored_email_legacy:
        if email_input_norm != stored_email_legacy:
            raise VaultAuthenticationError("El email de recuperación no coincide.")

    rec_kdf_json = recovery_json.get("kdf", {})
    if rec_kdf_json.get("name") != "argon2id":
        raise VaultError("KDF de recuperación no soportado.")

    salt = b64decode(rec_kdf_json["salt"])
    kdf_params = {
        "time_cost": int(rec_kdf_json.get("time_cost", DEFAULT_KDF_PARAMS["time_cost"])),
        "memory_cost": int(rec_kdf_json.get("memory_cost", DEFAULT_KDF_PARAMS["memory_cost"])),
        "parallelism": int(rec_kdf_json.get("parallelism", DEFAULT_KDF_PARAMS["parallelism"])),
        "hash_len": int(rec_kdf_json.get("hash_len", DEFAULT_KDF_PARAMS["hash_len"])),
    }

    # Normalizar respuesta (bóvedas nuevas)
    normalized_answer = _normalize_sq_answer(answer or "")
    recovery_key = derive_key(normalized_answer, None, salt, kdf_params)

    try:
        vault_key = decrypt_aes_gcm(recovery_key, recovery_json["vault_key"])
    except Exception:
        # Compatibilidad: intentar también con la respuesta "tal cual" usada en versiones anteriores
        try:
            legacy_key = derive_key((answer or "").strip(), None, salt, kdf_params)
            vault_key = decrypt_aes_gcm(legacy_key, recovery_json["vault_key"])
        except Exception as exc:  # noqa: BLE001
            raise VaultAuthenticationError("Respuesta de seguridad incorrecta.") from exc

    try:
        data_plain = decrypt_aes_gcm(vault_key, file_json["data"])
    except Exception as exc:  # noqa: BLE001
        raise VaultError("No se pudo descifrar los datos de la bóveda.") from exc

    data = json.loads(data_plain.decode("utf-8"))
    entries = data.get("entries", [])

    # envolver vault_key con nueva contraseña maestra / keyfile
    salt_main = generate_salt()
    main_kdf_params = DEFAULT_KDF_PARAMS.copy()
    master_key = derive_key(new_password, keyfile_bytes, salt_main, main_kdf_params)
    vault_key_section = encrypt_aes_gcm(master_key, vault_key)

    kdf_json = {
        "name": "argon2id",
        "salt": b64encode(salt_main),
        "time_cost": main_kdf_params["time_cost"],
        "memory_cost": main_kdf_params["memory_cost"],
        "parallelism": main_kdf_params["parallelism"],
        "hash_len": main_kdf_params["hash_len"],
    }

    file_json["kdf"] = kdf_json
    file_json["vault_key"] = vault_key_section

    # los datos siguen cifrados con la misma vault_key
    path.write_text(json.dumps(file_json, ensure_ascii=False, indent=2), encoding="utf-8")

    state = {
        "file_path": str(path),
        "vault_key": vault_key,
        "entries": entries,
        "file_json": file_json,
    }
    return state


def open_vault(file_path: str | Path, password: str, keyfile_bytes: bytes | None = None) -> dict:
    path = Path(file_path)
    text = path.read_text(encoding="utf-8")
    file_json = json.loads(text)

    magic = file_json.get("magic")
    if magic != MAGIC:
        raise VaultError("Formato de bóveda desconocido.")

    kdf_json = file_json.get("kdf", {})
    if kdf_json.get("name") != "argon2id":
        raise VaultError("KDF no soportado.")

    salt = b64decode(kdf_json["salt"])
    kdf_params = {
        "time_cost": int(kdf_json.get("time_cost", DEFAULT_KDF_PARAMS["time_cost"])),
        "memory_cost": int(kdf_json.get("memory_cost", DEFAULT_KDF_PARAMS["memory_cost"])),
        "parallelism": int(kdf_json.get("parallelism", DEFAULT_KDF_PARAMS["parallelism"])),
        "hash_len": int(kdf_json.get("hash_len", DEFAULT_KDF_PARAMS["hash_len"])),
    }

    master_key = derive_key(password, keyfile_bytes, salt, kdf_params)

    try:
        vault_key = decrypt_aes_gcm(master_key, file_json["vault_key"])
    except Exception as exc:  # noqa: BLE001
        raise VaultAuthenticationError("No se pudo descifrar la clave de bóveda.") from exc

    try:
        data_plain = decrypt_aes_gcm(vault_key, file_json["data"])
    except Exception as exc:  # noqa: BLE001
        raise VaultError("No se pudo descifrar los datos de la bóveda.") from exc

    data = json.loads(data_plain.decode("utf-8"))
    entries = data.get("entries", [])

    state = {
        "file_path": str(path),
        "vault_key": vault_key,
        "entries": entries,
        "file_json": file_json,
    }
    return state


def save_vault(state: dict) -> None:
    path = Path(state["file_path"])
    file_json = state["file_json"]
    vault_key: bytes = state["vault_key"]
    entries: list[dict] = state["entries"]

    data_plain = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
    data_section = encrypt_aes_gcm(vault_key, data_plain)
    file_json["data"] = data_section

    path.write_text(json.dumps(file_json, ensure_ascii=False, indent=2), encoding="utf-8")


def enable_recovery(state: dict) -> str:
    """Habilita o regenera la sección de recuperación en la bóveda.

    Devuelve un código de recuperación aleatorio (string) que debe
    entregarse al usuario en el recovery kit.
    """

    vault_key: bytes = state["vault_key"]
    file_json = state["file_json"]

    # Si ya existe un bloque de recuperación con código guardado, reutilizarlo
    existing_recovery = file_json.get("recovery")
    if isinstance(existing_recovery, dict) and "code" in existing_recovery:
        return existing_recovery["code"]

    # generar código de recuperación y parámetros KDF específicos (primera vez)
    recovery_code_bytes = generate_salt(32)
    recovery_code = b64encode(recovery_code_bytes)

    salt = generate_salt()
    kdf_params = DEFAULT_KDF_PARAMS.copy()
    recovery_key = derive_key(recovery_code, None, salt, kdf_params)

    recovery_section = encrypt_aes_gcm(recovery_key, vault_key)

    recovery_kdf_json = {
        "name": "argon2id",
        "salt": b64encode(salt),
        "time_cost": kdf_params["time_cost"],
        "memory_cost": kdf_params["memory_cost"],
        "parallelism": kdf_params["parallelism"],
        "hash_len": kdf_params["hash_len"],
    }

    file_json["recovery"] = {
        "kdf": recovery_kdf_json,
        "vault_key": recovery_section,
        "code": recovery_code,
    }

    return recovery_code


def enable_security_question_recovery(state: dict, email: str, question: str, answer: str) -> None:
    """Habilita una ruta de recuperación basada en pregunta secreta.

    La respuesta se usa como clave para envolver la vault_key. El email y la
    pregunta se guardan en claro como metadatos de ayuda.
    """

    vault_key: bytes = state["vault_key"]
    file_json = state["file_json"]

    email_hash = _hash_email(email)
    question = (question or "").strip()
    normalized_answer = _normalize_sq_answer(answer or "")
    if not (email_hash and question and normalized_answer):
        return

    salt = generate_salt()
    kdf_params = DEFAULT_KDF_PARAMS.copy()
    sq_key = derive_key(normalized_answer, None, salt, kdf_params)

    recovery_section = encrypt_aes_gcm(sq_key, vault_key)

    recovery_kdf_json = {
        "name": "argon2id",
        "salt": b64encode(salt),
        "time_cost": kdf_params["time_cost"],
        "memory_cost": kdf_params["memory_cost"],
        "parallelism": kdf_params["parallelism"],
        "hash_len": kdf_params["hash_len"],
    }

    file_json["recovery_sq"] = {
        "email_hash": email_hash,
        "question": question,
        "kdf": recovery_kdf_json,
        "vault_key": recovery_section,
    }


def recover_and_reset_master(
    file_path: str | Path,
    recovery_code: str,
    new_password: str,
    keyfile_bytes: bytes | None = None,
) -> dict:
    """Recupera la bóveda usando el código de recuperación y establece una nueva master password.

    Devuelve el nuevo estado de la bóveda (igual formato que open_vault).
    """

    path = Path(file_path)
    text = path.read_text(encoding="utf-8")
    file_json = json.loads(text)

    magic = file_json.get("magic")
    if magic != MAGIC:
        raise VaultError("Formato de bóveda desconocido.")

    recovery_json = file_json.get("recovery")
    if not recovery_json:
        raise VaultError("La bóveda no tiene recuperación habilitada.")

    rec_kdf_json = recovery_json.get("kdf", {})
    if rec_kdf_json.get("name") != "argon2id":
        raise VaultError("KDF de recuperación no soportado.")

    salt = b64decode(rec_kdf_json["salt"])
    kdf_params = {
        "time_cost": int(rec_kdf_json.get("time_cost", DEFAULT_KDF_PARAMS["time_cost"])),
        "memory_cost": int(rec_kdf_json.get("memory_cost", DEFAULT_KDF_PARAMS["memory_cost"])),
        "parallelism": int(rec_kdf_json.get("parallelism", DEFAULT_KDF_PARAMS["parallelism"])),
        "hash_len": int(rec_kdf_json.get("hash_len", DEFAULT_KDF_PARAMS["hash_len"])),
    }

    recovery_key = derive_key(recovery_code, None, salt, kdf_params)

    try:
        vault_key = decrypt_aes_gcm(recovery_key, recovery_json["vault_key"])
    except Exception as exc:  # noqa: BLE001
        raise VaultAuthenticationError(
            "No se pudo descifrar la clave de bóveda con el código de recuperación."
        ) from exc

    try:
        data_plain = decrypt_aes_gcm(vault_key, file_json["data"])
    except Exception as exc:  # noqa: BLE001
        raise VaultError("No se pudo descifrar los datos de la bóveda.") from exc

    data = json.loads(data_plain.decode("utf-8"))
    entries = data.get("entries", [])

    # envolver vault_key con nueva contraseña maestra / keyfile
    salt_main = generate_salt()
    main_kdf_params = DEFAULT_KDF_PARAMS.copy()
    master_key = derive_key(new_password, keyfile_bytes, salt_main, main_kdf_params)
    vault_key_section = encrypt_aes_gcm(master_key, vault_key)

    kdf_json = {
        "name": "argon2id",
        "salt": b64encode(salt_main),
        "time_cost": main_kdf_params["time_cost"],
        "memory_cost": main_kdf_params["memory_cost"],
        "parallelism": main_kdf_params["parallelism"],
        "hash_len": main_kdf_params["hash_len"],
    }

    file_json["kdf"] = kdf_json
    file_json["vault_key"] = vault_key_section

    # los datos siguen cifrados con la misma vault_key
    path.write_text(json.dumps(file_json, ensure_ascii=False, indent=2), encoding="utf-8")

    state = {
        "file_path": str(path),
        "vault_key": vault_key,
        "entries": entries,
        "file_json": file_json,
    }
    return state
