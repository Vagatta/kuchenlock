document.addEventListener("DOMContentLoaded", () => {
  const statusEl = document.getElementById("status");
  const form = document.getElementById("unlock-form");
  const passwordInput = document.getElementById("master-password");

  function setStatus(text, type) {
    statusEl.textContent = text;
    statusEl.className = "status " + (type || "");
  }

  async function checkStatus() {
    try {
      const res = await fetch("http://127.0.0.1:5000/api/entries");
      const data = await res.json().catch(() => ({}));
      if (data && data.error === "vault_locked") {
        setStatus("Bóveda bloqueada.", "status-warning");
      } else {
        setStatus("Bóveda desbloqueada.", "status-ok");
      }
    } catch (e) {
      setStatus("No se puede conectar con KuchenLock en 127.0.0.1:5000.", "status-error");
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = (passwordInput.value || "").trim();
    if (!password) {
      setStatus("La contraseña maestra es obligatoria.", "status-error");
      return;
    }

    setStatus("Desbloqueando bóveda...", "status-info");

    try {
      const res = await fetch("http://127.0.0.1:5000/api/unlock", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ password }),
      });

      const data = await res.json().catch(() => ({}));

      if (!res.ok || !data) {
        setStatus("Error al desbloquear la bóveda.", "status-error");
        return;
      }

      if (data.status === "ok") {
        setStatus("Bóveda desbloqueada.", "status-ok");
        passwordInput.value = "";
        return;
      }

      if (data.error === "password_required") {
        setStatus("La contraseña maestra es obligatoria.", "status-error");
        return;
      }

      if (data.error === "auth_failed") {
        const remaining = data.remaining_attempts;
        if (typeof remaining === "number") {
          setStatus(
            "Contraseña incorrecta. Intentos restantes antes de bloqueo: " + remaining + ".",
            "status-error"
          );
        } else {
          setStatus("Contraseña maestra o keyfile incorrectos.", "status-error");
        }
        return;
      }

      if (data.error === "temporarily_locked") {
        const seconds = data.remaining_seconds;
        if (typeof seconds === "number") {
          setStatus(
            "Demasiados intentos fallidos. Espera " + seconds + " segundos antes de volver a intentarlo.",
            "status-error"
          );
        } else {
          setStatus("La bóveda está bloqueada temporalmente.", "status-error");
        }
        return;
      }

      if (data.error === "no_vault") {
        setStatus("No existe ninguna bóveda. Crea una nueva en la aplicación local.", "status-error");
        return;
      }

      if (data.error === "open_failed") {
        setStatus("No se pudo abrir la bóveda.", "status-error");
        return;
      }

      setStatus("Respuesta inesperada del servidor.", "status-error");
    } catch (e) {
      setStatus("No se puede conectar con KuchenLock en 127.0.0.1:5000.", "status-error");
    }
  });

  checkStatus();
});
