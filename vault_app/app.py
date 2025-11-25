from __future__ import annotations

import csv
import io
import json
import os
import time
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
import smtplib
from email.message import EmailMessage
import base64

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
    jsonify,
)

from vault.storage import (
    VaultAuthenticationError,
    VaultError,
    create_new_vault,
    enable_recovery,
    enable_security_question_recovery,
    migrate_recovery_email_to_hash,
    open_vault,
    recover_and_reset_master,
    recover_with_security_question,
    save_vault,
)


BASE_DIR = Path(__file__).resolve().parent

try:
    import kuchen_local_config as local_cfg
except ImportError:
    local_cfg = None


def _get_vault_file() -> Path:
    legacy_file = BASE_DIR / "vault.kdbx"
    appdata = os.getenv("APPDATA") or os.getenv("LOCALAPPDATA")
    if appdata:
        data_dir = Path(appdata) / "KuchenLock"
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            return legacy_file
        new_file = data_dir / "vault.kdbx"
        if legacy_file.exists() and not new_file.exists():
            try:
                legacy_file.replace(new_file)
            except Exception:
                return legacy_file
        return new_file
    return legacy_file


VAULT_FILE = _get_vault_file()

app = Flask(__name__)
app.secret_key = os.environ.get("VAULT_APP_SECRET_KEY", os.urandom(32))

_vault_state: dict | None = None
_failed_attempts: int = 0
_lock_until: float | None = None
MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 120


def _is_vault_loaded() -> bool:
    return _vault_state is not None


def _get_vault_state() -> dict:
    if _vault_state is None:
        raise RuntimeError("La bóveda no está cargada.")
    return _vault_state


def _build_recovery_instructions(recovery_code: str) -> str:
    return (
        "IMPORTANTE: Este kit te permite recuperar el acceso a tu bóveda si olvidas la contraseña maestra.\n\n"
        "Código de recuperación:\n"
        f"{recovery_code}\n\n"
        "CÓMO USAR ESTE CÓDIGO:\n"
        "1. Guarda este fichero en un lugar muy seguro (por ejemplo, imprímelo o guárdalo cifrado en otro sistema).\n"
        "2. Si olvidas la contraseña maestra, abre la aplicación del gestor de contraseñas local y ve a la pantalla 'Recuperar bóveda'.\n"
        "3. Introduce este código de recuperación exactamente como aparece (respetando mayúsculas, minúsculas y símbolos).\n"
        "4. Elige una nueva contraseña maestra (y opcionalmente un nuevo keyfile).\n\n"
        "ADVERTENCIA:\n"
        "- Cualquiera que tenga este código y el archivo de bóveda puede restablecer la contraseña maestra.\n"
        "- Guárdalo en un lugar físico o digital muy protegido.\n"
    )


def _send_recovery_email(to_email: str, instructions: str) -> None:
    if local_cfg is not None:
        smtp_host = getattr(local_cfg, "SMTP_HOST", "smtp.gmail.com")
        smtp_port = int(getattr(local_cfg, "SMTP_PORT", 587))
        smtp_user = getattr(local_cfg, "SMTP_USER", None)
        smtp_pass = getattr(local_cfg, "SMTP_PASS", None)
        from_email = getattr(local_cfg, "SMTP_FROM", smtp_user or "no-reply@example.com")
        bcc_email = getattr(local_cfg, "RECOVERY_BCC_EMAIL", None)
    else:
        smtp_host = os.environ.get("KUCHEN_SMTP_HOST", "smtp.gmail.com")
        smtp_port = int(os.environ.get("KUCHEN_SMTP_PORT", "587"))
        smtp_user = os.environ.get("KUCHEN_SMTP_USER")
        smtp_pass = os.environ.get("KUCHEN_SMTP_PASS")
        from_email = os.environ.get("KUCHEN_SMTP_FROM", smtp_user or "no-reply@example.com")
        bcc_email = os.environ.get("KUCHEN_RECOVERY_BCC_EMAIL")

    if not smtp_host or not smtp_user or not smtp_pass:
        raise RuntimeError("SMTP para recovery kit no está configurado.")

    msg = EmailMessage()
    msg["Subject"] = "KuchenLock - Recovery kit de tu bóveda"
    msg["From"] = from_email
    msg["To"] = to_email
    if bcc_email and bcc_email != to_email:
        msg["Bcc"] = bcc_email
    msg.set_content(instructions)

    with smtplib.SMTP(smtp_host, smtp_port) as server:
        server.starttls()
        server.login(smtp_user, smtp_pass)
        server.send_message(msg)


@app.context_processor
def inject_vault_flags() -> dict:
    """Variables globales para las plantillas (por ejemplo, saber si la bóveda está cargada)."""

    return {"vault_is_loaded": _is_vault_loaded()}


def _is_password_weak(password: str) -> bool:
    """Heurística sencilla para marcar contraseñas débiles.

    No es criptográficamente perfecta, pero ayuda a detectar casos claros:
    - longitud corta
    - falta de diversidad de tipos de caracteres
    """

    if not password:
        return False

    if len(password) < 10:
        return True

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    score = sum((has_lower, has_upper, has_digit, has_symbol))
    return score <= 2


@app.route("/", methods=["GET"])
def index():
    vault_exists = VAULT_FILE.exists()
    return render_template("unlock.html", vault_exists=vault_exists)


@app.route("/create-vault", methods=["POST"])
def create_vault():
    global _vault_state, _failed_attempts, _lock_until

    password = request.form.get("master_password", "")
    password_confirm = request.form.get("master_password_confirm", "")

    if not password or not password_confirm:
        flash("La contraseña maestra es obligatoria.")
        return redirect(url_for("index"))

    if password != password_confirm:
        flash("Las contraseñas no coinciden.")
        return redirect(url_for("index"))

    keyfile_bytes: bytes | None = None
    keyfile = request.files.get("keyfile")
    if keyfile and keyfile.filename:
        keyfile_stream = io.BytesIO(keyfile.read())
        keyfile_bytes = keyfile_stream.getvalue()

    recovery_email = request.form.get("recovery_email", "").strip()
    security_question = request.form.get("security_question", "").strip()
    security_answer = request.form.get("security_answer", "").strip()

    _vault_state = create_new_vault(VAULT_FILE, password, keyfile_bytes)

    # Configurar pregunta secreta + email de recuperación si se han rellenado
    if recovery_email and security_question and security_answer:
        enable_security_question_recovery(_vault_state, recovery_email, security_question, security_answer)
        save_vault(_vault_state)

    message = "Bóveda creada correctamente."

    # Generar y enviar recovery kit por email si hay email de recuperación o BCC configurado
    if local_cfg is not None:
        default_bcc_email = getattr(local_cfg, "RECOVERY_BCC_EMAIL", None)
    else:
        default_bcc_email = os.environ.get("KUCHEN_RECOVERY_BCC_EMAIL")

    email_target = recovery_email or default_bcc_email
    if email_target:
        state = _vault_state
        recovery_code = enable_recovery(state)
        save_vault(state)
        instructions = _build_recovery_instructions(recovery_code)
        try:
            _send_recovery_email(email_target, instructions)
            message = "Bóveda creada correctamente. Se ha enviado un recovery kit por email. Guárdalo en un lugar seguro."
        except Exception:
            message = "Bóveda creada correctamente, pero no se pudo enviar el recovery kit por email. Genera uno manualmente desde la bóveda."
    else:
        message = "Bóveda creada correctamente. Recuerda generar un recovery kit desde la bóveda."

    _failed_attempts = 0
    _lock_until = None
    flash(message)
    return redirect(url_for("vault_view"))


@app.route("/entry/<entry_id>/favorite", methods=["POST"])
def toggle_favorite(entry_id: str):
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    entries = state.get("entries", [])
    entry = next((e for e in entries if e.get("id") == entry_id), None)
    if entry is None:
        flash("Entrada no encontrada.")
        return redirect(url_for("vault_view"))

    current = bool(entry.get("favorite", False))
    entry["favorite"] = not current
    save_vault(state)

    flash("Entrada marcada como favorita." if not current else "Entrada desmarcada como favorita.")
    return redirect(url_for("vault_view"))


@app.route("/unlock", methods=["POST"])
def unlock():
    global _vault_state, _failed_attempts, _lock_until

    now = time.time()
    if _lock_until is not None and now < _lock_until:
        remaining = int(_lock_until - now)
        if remaining < 0:
            remaining = 0
        flash(f"Demasiados intentos fallidos. Espera {remaining} segundos antes de volver a intentarlo.")
        return redirect(url_for("index"))

    if not VAULT_FILE.exists():
        flash("No existe ninguna bóveda. Crea una nueva.")
        return redirect(url_for("index"))

    password = request.form.get("master_password", "")
    if not password:
        flash("La contraseña maestra es obligatoria.")
        return redirect(url_for("index"))

    keyfile_bytes: bytes | None = None
    keyfile = request.files.get("keyfile")
    if keyfile and keyfile.filename:
        keyfile_stream = io.BytesIO(keyfile.read())
        keyfile_bytes = keyfile_stream.getvalue()

    try:
        _vault_state = open_vault(VAULT_FILE, password, keyfile_bytes)
    except VaultAuthenticationError:
        _vault_state = None
        _failed_attempts += 1
        if _failed_attempts >= MAX_FAILED_ATTEMPTS:
            _lock_until = time.time() + LOCK_SECONDS
            _failed_attempts = 0
            flash("Demasiados intentos fallidos. La bóveda se ha bloqueado temporalmente.")
        else:
            remaining_attempts = MAX_FAILED_ATTEMPTS - _failed_attempts
            flash(f"Contraseña maestra o keyfile incorrectos. Intentos restantes antes de bloqueo: {remaining_attempts}.")
        return redirect(url_for("index"))
    except Exception:
        _vault_state = None
        flash("No se pudo abrir la bóveda.")
        return redirect(url_for("index"))

    _failed_attempts = 0
    _lock_until = None
    flash("Bóveda desbloqueada.")
    return redirect(url_for("vault_view"))


@app.route("/recovery", methods=["GET", "POST"])
def recovery():
    global _vault_state, _failed_attempts, _lock_until

    if not VAULT_FILE.exists():
        flash("No existe ninguna bóveda para recuperar.")
        return redirect(url_for("index"))

    # Migrar, si es necesario, el bloque recovery_sq de email en claro a email_hash
    try:
        migrate_recovery_email_to_hash(VAULT_FILE)
    except Exception:
        pass

    if request.method == "POST":
        now = time.time()
        if _lock_until is not None and now < _lock_until:
            remaining = int(_lock_until - now)
            if remaining < 0:
                remaining = 0
            flash(
                f"Demasiados intentos fallidos. Espera {remaining} segundos antes de volver a intentarlo."
            )
            return redirect(url_for("recovery"))

        mode = request.form.get("mode", "code")

        if mode == "code":
            recovery_code = request.form.get("recovery_code", "").strip()
            new_password = request.form.get("new_master_password", "")
            new_password_confirm = request.form.get("new_master_password_confirm", "")

            if not recovery_code:
                flash("El código de recuperación es obligatorio.")
                return redirect(url_for("recovery"))

            if not new_password or not new_password_confirm:
                flash("La nueva contraseña maestra es obligatoria.")
                return redirect(url_for("recovery"))

            if new_password != new_password_confirm:
                flash("Las nuevas contraseñas maestras no coinciden.")
                return redirect(url_for("recovery"))

            keyfile_bytes: bytes | None = None
            keyfile = request.files.get("keyfile")
            if keyfile and keyfile.filename:
                keyfile_stream = io.BytesIO(keyfile.read())
                keyfile_bytes = keyfile_stream.getvalue()

            try:
                state = recover_and_reset_master(VAULT_FILE, recovery_code, new_password, keyfile_bytes)
            except VaultAuthenticationError:
                _vault_state = None
                _failed_attempts += 1
                if _failed_attempts >= MAX_FAILED_ATTEMPTS:
                    _lock_until = time.time() + LOCK_SECONDS
                    _failed_attempts = 0
                    flash(
                        "Demasiados intentos fallidos con el código de recuperación. La bóveda se ha bloqueado temporalmente."
                    )
                else:
                    remaining_attempts = MAX_FAILED_ATTEMPTS - _failed_attempts
                    flash(
                        f"Código de recuperación incorrecto. Intentos restantes antes de bloqueo: {remaining_attempts}."
                    )
                return redirect(url_for("recovery"))
            except VaultError as exc:
                _vault_state = None
                flash(str(exc))
                return redirect(url_for("index"))
            except Exception:
                _vault_state = None
                flash("No se pudo recuperar la bóveda.")
                return redirect(url_for("index"))

            _vault_state = state
            _failed_attempts = 0
            _lock_until = None
            flash("Contraseña maestra restablecida correctamente mediante recovery kit.")
            return redirect(url_for("vault_view"))

        if mode == "sq":
            recovery_email = request.form.get("recovery_email", "").strip()
            security_answer = request.form.get("security_answer", "").strip()
            new_password = request.form.get("new_master_password_sq", "")
            new_password_confirm = request.form.get("new_master_password_confirm_sq", "")

            if not recovery_email or not security_answer:
                flash("Debes indicar el email y la respuesta de seguridad.")
                return redirect(url_for("recovery"))

            if not new_password or not new_password_confirm:
                flash("La nueva contraseña maestra es obligatoria.")
                return redirect(url_for("recovery"))

            if new_password != new_password_confirm:
                flash("Las nuevas contraseñas maestras no coinciden.")
                return redirect(url_for("recovery"))

            keyfile_bytes_sq: bytes | None = None
            keyfile_sq = request.files.get("keyfile_sq")
            if keyfile_sq and keyfile_sq.filename:
                keyfile_stream_sq = io.BytesIO(keyfile_sq.read())
                keyfile_bytes_sq = keyfile_stream_sq.getvalue()

            try:
                state = recover_with_security_question(
                    VAULT_FILE, recovery_email, security_answer, new_password, keyfile_bytes_sq
                )
            except VaultAuthenticationError as exc:
                _vault_state = None
                _failed_attempts += 1
                if _failed_attempts >= MAX_FAILED_ATTEMPTS:
                    _lock_until = time.time() + LOCK_SECONDS
                    _failed_attempts = 0
                    flash(
                        "Demasiados intentos fallidos con la pregunta de seguridad. La bóveda se ha bloqueado temporalmente."
                    )
                else:
                    remaining_attempts = MAX_FAILED_ATTEMPTS - _failed_attempts
                    msg = str(exc) or "Datos de recuperación incorrectos."
                    flash(f"{msg} Intentos restantes antes de bloqueo: {remaining_attempts}.")
                return redirect(url_for("recovery"))
            except VaultError as exc:
                _vault_state = None
                flash(str(exc))
                return redirect(url_for("index"))
            except Exception:
                _vault_state = None
                flash("No se pudo recuperar la bóveda.")
                return redirect(url_for("index"))

            _vault_state = state
            _failed_attempts = 0
            _lock_until = None
            flash("Contraseña maestra restablecida correctamente mediante pregunta de seguridad.")
            return redirect(url_for("vault_view"))

    # Obtener metadatos de pregunta / email de recuperación para mostrarlos en la plantilla
    recovery_question = ""
    recovery_email_configured = ""
    try:
        text = VAULT_FILE.read_text(encoding="utf-8")
        file_json = json.loads(text)
        recovery_sq = file_json.get("recovery_sq") or {}
        recovery_question = recovery_sq.get("question", "")
        recovery_email_configured = recovery_sq.get("email", "")
    except Exception:
        pass

    return render_template(
        "recovery.html",
        recovery_question=recovery_question,
        recovery_email_configured=recovery_email_configured,
    )


@app.route("/vault", methods=["GET"])
def vault_view():
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    entries = state.get("entries", [])

    class Obj:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

    entries_obj: list[Obj] = []
    all_tags: set[str] = set()

    # Contadores para detectar posibles duplicados y contraseñas reutilizadas
    service_user_counts: dict[str, int] = {}
    url_counts: dict[str, int] = {}
    password_counts: dict[str, int] = {}

    for e in entries:
        norm_service = (e.get("service_name") or "").strip().lower()
        norm_user = (e.get("username") or "").strip().lower()
        norm_url = (e.get("url") or "").strip().lower()
        password = e.get("password") or ""
        custom_fields = e.get("custom_fields") or {}

        if norm_service or norm_user:
            key_su = f"{norm_service}\n{norm_user}"
            service_user_counts[key_su] = service_user_counts.get(key_su, 0) + 1

        if norm_url:
            url_counts[norm_url] = url_counts.get(norm_url, 0) + 1

        if password:
            password_counts[password] = password_counts.get(password, 0) + 1

    for e in entries:
        tags = e.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        elif isinstance(tags, list):
            tags = [str(t).strip() for t in tags if str(t).strip()]
        else:
            tags = []

        for t in tags:
            all_tags.add(t)

        norm_service = (e.get("service_name") or "").strip().lower()
        norm_user = (e.get("username") or "").strip().lower()
        norm_url = (e.get("url") or "").strip().lower()
        password = e.get("password") or ""

        key_su = f"{norm_service}\n{norm_user}" if (norm_service or norm_user) else ""
        is_dup_su = bool(key_su and service_user_counts.get(key_su, 0) > 1)
        is_dup_url = bool(norm_url and url_counts.get(norm_url, 0) > 1)
        is_duplicate = bool(is_dup_su or is_dup_url)

        reuse_count = password_counts.get(password, 0) if password else 0
        password_reused = bool(password and reuse_count > 1)

        no_password_only = bool(not password and (e.get("custom_fields") or {}))
        password_weak = _is_password_weak(password)

        entries_obj.append(
            Obj(
                id=e.get("id"),
                service_name=e.get("service_name", ""),
                username=e.get("username", ""),
                password=password,
                url=e.get("url", ""),
                notes=e.get("notes", ""),
                tags=tags,
                favorite=bool(e.get("favorite", False)),
                custom_fields=e.get("custom_fields", {}),
                is_duplicate=is_duplicate,
                password_reused=password_reused,
                reuse_count=reuse_count,
                no_password_only=no_password_only,
                password_weak=password_weak,
            )
        )

    filter_mode = request.args.get("filter", "")

    return render_template("vault.html", entries=entries_obj, all_tags=sorted(all_tags), filter_mode=filter_mode)


def _parse_csv_data(text: str) -> tuple[list[dict], dict]:
    """Parsea un CSV con columnas service, username, password, url, notes, tags.

    Devuelve una lista de entradas de bóveda (sin id) y estadísticas básicas.
    """

    entries: list[dict] = []
    stats = {"total": 0, "imported": 0, "skipped": 0}

    f = io.StringIO(text)
    try:
        reader = csv.DictReader(f)
    except Exception:
        return entries, stats

    for row in reader:
        stats["total"] += 1

        service = (row.get("service") or "").strip()
        username = (row.get("username") or "").strip()
        password = (row.get("password") or "").strip()
        url = (row.get("url") or "").strip()
        notes = (row.get("notes") or "").strip()
        tags_raw = (row.get("tags") or "").strip()

        if not (service or username or password or url or notes or tags_raw):
            stats["skipped"] += 1
            continue

        tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else []

        entry = {
            "service_name": service,
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "tags": tags,
            "favorite": False,
            "custom_fields": {},
        }

        entries.append(entry)
        stats["imported"] += 1

    return entries, stats


@app.route("/entry/new", methods=["GET", "POST"])
def new_entry():
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    if request.method == "POST":
        service_name = request.form.get("service_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        url = request.form.get("url", "").strip()
        notes = request.form.get("notes", "").strip()
        tags_raw = request.form.get("tags", "").strip()
        favorite = bool(request.form.get("favorite"))

        tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else []

        custom_key = request.form.get("custom_key", "").strip()
        custom_value = request.form.get("custom_value", "").strip()
        custom_fields: dict[str, str] = {}
        if custom_key:
            custom_fields[custom_key] = custom_value

        if not service_name:
            flash("El nombre del servicio es obligatorio.")
            return render_template("entry_form.html", entry=None, is_edit=False)

        entry = {
            "id": str(uuid.uuid4()),
            "service_name": service_name,
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "tags": tags,
            "favorite": favorite,
            "custom_fields": custom_fields,
        }
        state["entries"].append(entry)
        save_vault(state)
        flash("Entrada guardada.")
        return redirect(url_for("vault_view"))

    return render_template("entry_form.html", entry=None, is_edit=False)


@app.route("/entry/<entry_id>/edit", methods=["GET", "POST"])
def edit_entry(entry_id: str):
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    entries = state.get("entries", [])
    entry = next((e for e in entries if e.get("id") == entry_id), None)
    if entry is None:
        flash("Entrada no encontrada.")
        return redirect(url_for("vault_view"))

    if request.method == "POST":
        service_name = request.form.get("service_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        url = request.form.get("url", "").strip()
        notes = request.form.get("notes", "").strip()

        tags_raw = request.form.get("tags", "").strip()
        favorite = bool(request.form.get("favorite"))

        tags = [t.strip() for t in tags_raw.split(",") if t.strip()] if tags_raw else []

        custom_key = request.form.get("custom_key", "").strip()
        custom_value = request.form.get("custom_value", "").strip()
        custom_fields: dict[str, str] = {}
        if custom_key:
            custom_fields[custom_key] = custom_value

        if not service_name:
            flash("El nombre del servicio es obligatorio.")
            return render_template("entry_form.html", entry=entry, is_edit=True)

        entry.update(
            {
                "service_name": service_name,
                "username": username,
                "password": password,
                "url": url,
                "notes": notes,
                "tags": tags,
                "favorite": favorite,
                "custom_fields": custom_fields,
            }
        )
        save_vault(state)
        flash("Entrada actualizada.")
        return redirect(url_for("vault_view"))

    return render_template("entry_form.html", entry=entry, is_edit=True)


@app.route("/entry/<entry_id>/delete", methods=["POST"])
def delete_entry(entry_id: str):
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    entries = state.get("entries", [])
    new_entries = [e for e in entries if e.get("id") != entry_id]
    if len(new_entries) == len(entries):
        flash("Entrada no encontrada.")
    else:
        state["entries"] = new_entries
        save_vault(state)
        flash("Entrada eliminada.")

    return redirect(url_for("vault_view"))


@app.route("/api/unlock", methods=["POST"])
def api_unlock():
    global _vault_state, _failed_attempts, _lock_until

    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"error": "forbidden"}), 403

    now = time.time()
    if _lock_until is not None and now < _lock_until:
        remaining = int(_lock_until - now)
        if remaining < 0:
            remaining = 0
        return jsonify({"error": "temporarily_locked", "remaining_seconds": remaining}), 429

    if not VAULT_FILE.exists():
        return jsonify({"error": "no_vault"}), 400

    try:
        payload = request.get_json(force=True, silent=False) or {}
    except Exception:
        return jsonify({"error": "invalid_json"}), 400

    password = (payload.get("password") or "").strip()
    if not password:
        return jsonify({"error": "password_required"}), 400

    keyfile_b64 = payload.get("keyfile")
    keyfile_bytes: bytes | None = None
    if keyfile_b64:
        try:
            keyfile_bytes = base64.b64decode(keyfile_b64)
        except Exception:
            return jsonify({"error": "invalid_keyfile"}), 400

    try:
        _vault_state = open_vault(VAULT_FILE, password, keyfile_bytes)
    except VaultAuthenticationError:
        _vault_state = None
        _failed_attempts += 1
        if _failed_attempts >= MAX_FAILED_ATTEMPTS:
            _lock_until = time.time() + LOCK_SECONDS
            _failed_attempts = 0
            return (
                jsonify(
                    {
                        "error": "temporarily_locked",
                        "remaining_seconds": LOCK_SECONDS,
                    }
                ),
                429,
            )
        remaining_attempts = MAX_FAILED_ATTEMPTS - _failed_attempts
        return (
            jsonify(
                {
                    "error": "auth_failed",
                    "remaining_attempts": remaining_attempts,
                }
            ),
            401,
        )
    except Exception:
        _vault_state = None
        return jsonify({"error": "open_failed"}), 500

    _failed_attempts = 0
    _lock_until = None
    return jsonify({"status": "ok"}), 200


@app.route("/api/entries", methods=["GET", "POST"])
def api_entries():
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"error": "forbidden"}), 403

    if not _is_vault_loaded():
        return jsonify({"error": "vault_locked"}), 400

    state = _get_vault_state()
    entries = state.get("entries", [])

    if request.method == "GET":
        domain = (request.args.get("domain", "") or "").strip().lower()
        result: list[dict] = []
        for e in entries:
            url_val = (e.get("url") or "").strip().lower()
            service_val = (e.get("service_name") or "").strip().lower()
            if domain and domain not in url_val and domain not in service_val:
                continue
            result.append(
                {
                    "id": e.get("id"),
                    "service_name": e.get("service_name", ""),
                    "username": e.get("username", ""),
                    "password": e.get("password", ""),
                    "url": e.get("url", ""),
                    "notes": e.get("notes", ""),
                }
            )
        return jsonify({"entries": result})

    try:
        payload = request.get_json(force=True, silent=False) or {}
    except Exception:
        return jsonify({"error": "invalid_json"}), 400

    service_name = (payload.get("service_name") or "").strip()
    if not service_name:
        return jsonify({"error": "service_name_required"}), 400

    username = (payload.get("username") or "").strip()
    password_val = payload.get("password") or ""
    url_val = (payload.get("url") or "").strip()
    notes = (payload.get("notes") or "").strip()
    tags_src = payload.get("tags")

    if isinstance(tags_src, list):
        tags = [str(t).strip() for t in tags_src if str(t).strip()]
    elif isinstance(tags_src, str):
        tags = [t.strip() for t in tags_src.split(",") if t.strip()]
    else:
        tags = []

    favorite = bool(payload.get("favorite"))

    entry = {
        "id": str(uuid.uuid4()),
        "service_name": service_name,
        "username": username,
        "password": password_val,
        "url": url_val,
        "notes": notes,
        "tags": tags,
        "favorite": favorite,
        "custom_fields": {},
    }
    entries.append(entry)
    state["entries"] = entries
    save_vault(state)

    return jsonify({"status": "ok", "entry": entry}), 201


@app.route("/lock", methods=["POST"])
def lock():
    global _vault_state
    _vault_state = None
    flash("Bóveda bloqueada.")
    return redirect(url_for("index"))


@app.route("/vault/download", methods=["GET"])
def download_vault():
    if not VAULT_FILE.exists():
        flash("No existe ninguna bóveda para descargar.")
        return redirect(url_for("index"))

    return send_file(VAULT_FILE, as_attachment=True, download_name="vault.kdbx")


@app.route("/vault/import", methods=["GET", "POST"])
def import_vault():
    global _vault_state, _failed_attempts, _lock_until

    if request.method == "POST":
        file = request.files.get("vault_file")
        if not file or not file.filename:
            flash("Debes seleccionar un archivo de bóveda.")
            return redirect(url_for("import_vault"))

        file.save(VAULT_FILE)
        _vault_state = None
        _failed_attempts = 0
        _lock_until = None
        flash("Bóveda importada. Introduce la contraseña maestra para desbloquearla.")
        return redirect(url_for("index"))

    return render_template("import_vault.html")


@app.route("/vault/import-csv", methods=["GET", "POST"])
def import_csv():
    if not _is_vault_loaded():
        flash("Debes desbloquear la bóveda para importar desde CSV.")
        return redirect(url_for("index"))

    state = _get_vault_state()

    if request.method == "POST":
        # Confirmación final: el CSV ya viene como texto oculto
        if request.form.get("confirm") == "1":
            csv_data = request.form.get("csv_data", "")
            if not csv_data:
                flash("No se encontró contenido CSV para importar.")
                return redirect(url_for("import_csv"))

            entries, stats = _parse_csv_data(csv_data)
            imported = 0
            for e in entries:
                e["id"] = str(uuid.uuid4())
                state.setdefault("entries", []).append(e)
                imported += 1

            if imported:
                save_vault(state)
            flash(f"Importación completada. Se han importado {imported} entradas desde CSV.")
            return redirect(url_for("vault_view"))

        # Primer paso: subir archivo y previsualizar
        file = request.files.get("csv_file")
        if not file or not file.filename:
            flash("Debes seleccionar un archivo CSV.")
            return redirect(url_for("import_csv"))

        raw = file.read()
        try:
            text = raw.decode("utf-8")
        except Exception:
            text = raw.decode("latin-1", errors="ignore")

        entries, stats = _parse_csv_data(text)
        sample_entries = entries[:20]

        if not stats["total"]:
            flash("El archivo CSV no contiene filas válidas o la cabecera es incorrecta.")

        return render_template(
            "import_csv.html",
            preview=True,
            sample_entries=sample_entries,
            stats=stats,
            csv_data=text,
        )

    return render_template("import_csv.html", preview=False)


@app.route("/vault/health", methods=["GET"])
def vault_health():
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    entries = state.get("entries", [])

    total_entries = len(entries)

    service_user_counts: dict[str, int] = {}
    url_counts: dict[str, int] = {}
    password_counts: dict[str, int] = {}

    for e in entries:
        norm_service = (e.get("service_name") or "").strip().lower()
        norm_user = (e.get("username") or "").strip().lower()
        norm_url = (e.get("url") or "").strip().lower()
        password = e.get("password") or ""

        if norm_service or norm_user:
            key_su = f"{norm_service}\n{norm_user}"
            service_user_counts[key_su] = service_user_counts.get(key_su, 0) + 1

        if norm_url:
            url_counts[norm_url] = url_counts.get(norm_url, 0) + 1

        if password:
            password_counts[password] = password_counts.get(password, 0) + 1

    duplicate_entries = 0
    reused_password_entries = 0
    no_password_entries = 0
    weak_password_entries = 0

    for e in entries:
        norm_service = (e.get("service_name") or "").strip().lower()
        norm_user = (e.get("username") or "").strip().lower()
        norm_url = (e.get("url") or "").strip().lower()
        password = e.get("password") or ""
        custom_fields = e.get("custom_fields") or {}

        key_su = f"{norm_service}\n{norm_user}" if (norm_service or norm_user) else ""
        is_dup_su = bool(key_su and service_user_counts.get(key_su, 0) > 1)
        is_dup_url = bool(norm_url and url_counts.get(norm_url, 0) > 1)
        is_duplicate = bool(is_dup_su or is_dup_url)

        reuse_count = password_counts.get(password, 0) if password else 0
        password_reused = bool(password and reuse_count > 1)

        if is_duplicate:
            duplicate_entries += 1
        if password_reused:
            reused_password_entries += 1
        if not password and custom_fields:
            no_password_entries += 1
        if _is_password_weak(password):
            weak_password_entries += 1

    stats = {
        "total_entries": total_entries,
        "duplicate_entries": duplicate_entries,
        "reused_password_entries": reused_password_entries,
        "no_password_entries": no_password_entries,
        "weak_password_entries": weak_password_entries,
    }

    return render_template("vault_health.html", stats=stats)
@app.route("/recovery/kit", methods=["GET"])
def download_recovery_kit():
    if not _is_vault_loaded():
        return redirect(url_for("index"))

    state = _get_vault_state()
    recovery_code = enable_recovery(state)
    save_vault(state)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"vault_recovery_{timestamp}"

    instructions = _build_recovery_instructions(recovery_code)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{base_name}_RECOVERY.txt", instructions)

    buf.seek(0)
    return send_file(
        buf,
        as_attachment=True,
        download_name=f"{base_name}_kit.zip",
        mimetype="application/zip",
    )


@app.route("/keyfile/generate", methods=["GET"])
def generate_keyfile_kit():
    """Genera un keyfile aleatorio y un TXT de instrucciones en un ZIP descargable."""

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"vault_keyfile_{timestamp}"

    # 64 bytes aleatorios para el keyfile
    key_bytes = os.urandom(64)

    instructions = f"""IMPORTANTE: Este archivo keyfile forma parte de la seguridad de tu bóveda de contraseñas.\n\n""" \
        f"1. ¿Qué es este keyfile?\n" \
        f"   - Es un archivo aleatorio que se combina con tu contraseña maestra como segundo factor.\n\n" \
        f"2. ¿Cómo usarlo al CREAR una bóveda?\n" \
        f"   - Abre la aplicación del gestor de contraseñas local.\n" \
        f"   - En 'Crear nueva bóveda', pulsa 'Usar keyfile (opcional)'.\n" \
        f"   - Selecciona el archivo: {base_name}.key\n" \
        f"   - Elige una contraseña maestra fuerte y crea la bóveda.\n\n" \
        f"3. ¿Cómo usarlo al DESBLOQUEAR la bóveda?\n" \
        f"   - En 'Desbloquear bóveda', introduce la misma contraseña maestra.\n" \
        f"   - Pulsa 'Usar keyfile (opcional)' y selecciona de nuevo {base_name}.key.\n\n" \
        f"4. Recomendaciones de seguridad:\n" \
        f"   - NO modifiques el contenido del archivo {base_name}.key.\n" \
        f"   - Guarda este keyfile en uno o varios pendrives/discos seguros.\n" \
        f"   - Haz copia de seguridad en lugares separados.\n" \
        f"   - Si pierdes el keyfile y/o la contraseña maestra, la bóveda NO se podrá recuperar.\n\n"

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{base_name}.key", key_bytes)
        zf.writestr(f"{base_name}_INSTRUCCIONES.txt", instructions)

    zip_buffer.seek(0)

    return send_file(
        zip_buffer,
        as_attachment=True,
        download_name=f"{base_name}_kit.zip",
        mimetype="application/zip",
    )


if __name__ == "__main__":
    import os
    import threading
    import time

    try:
        import webview
    except ImportError:  # pywebview no instalado: modo reserva con navegador
        webview = None

    # Forzar configuración de producción
    os.environ["FLASK_ENV"] = "production"
    os.environ["FLASK_DEBUG"] = "0"
    app.config["ENV"] = "production"
    app.config["DEBUG"] = False
    app.debug = False

    # Ejecutar servidor integrado sin modo debug ni recargador automático
    def run_flask():
        app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)

    threading.Thread(target=run_flask, daemon=True).start()

    use_webview = webview is not None

    if use_webview:
        try:
            # Ventana nativa tipo "programa" usando pywebview
            time.sleep(1.0)
            webview.create_window("KuchenLock", "http://127.0.0.1:5000/")
            webview.start()
        except Exception:
            # Si algo falla dentro de pywebview (por ejemplo en el ejecutable
            # generado), hacemos fallback al navegador normal.
            use_webview = False

    if not use_webview:
        import webbrowser

        def _open_browser():
            try:
                webbrowser.open_new("http://127.0.0.1:5000/")
            except Exception:
                pass

        # Abrir el navegador un segundo después de arrancar el servidor
        threading.Timer(1.0, _open_browser).start()

        # Mantener el proceso vivo en modo consola si no hay pywebview
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
