// Content script: detecta formularios de login y propone guardar en KuchenLoc
function guessUsernameField(form) {
  // Buscar primero email
  let field = form.querySelector('input[type="email"]');
  if (field) return field;

  // Buscar por nombre típico de usuario
  const candidates = Array.from(
    form.querySelectorAll('input[type="text"], input:not([type])')
  );
  const patterns = ["user", "usuario", "login", "correo", "email", "mail"];
  for (const input of candidates) {
    const name = (input.name || "").toLowerCase();
    const id = (input.id || "").toLowerCase();
    if (patterns.some((p) => name.includes(p) || id.includes(p))) {
      return input;
    }
  }

  // Si no encontramos nada claro, devolver el primero de texto si existe
  return candidates[0] || null;
}

function showVaultLockedBanner() {
  if (document.getElementById("kuchenlock-vault-locked-banner")) {
    return;
  }

  const banner = document.createElement("div");
  banner.id = "kuchenlock-vault-locked-banner";
  banner.style.position = "fixed";
  banner.style.bottom = "16px";
  banner.style.right = "16px";
  banner.style.zIndex = "2147483647";
  banner.style.background = "#1f2933";
  banner.style.color = "#f9fafb";
  banner.style.padding = "12px 16px";
  banner.style.borderRadius = "8px";
  banner.style.boxShadow = "0 4px 12px rgba(0,0,0,0.3)";
  banner.style.fontFamily = "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
  banner.style.fontSize = "13px";
  banner.style.maxWidth = "320px";

  const title = document.createElement("div");
  title.textContent = "KuchenLock";
  title.style.fontWeight = "600";
  title.style.marginBottom = "4px";

  const msg = document.createElement("div");
  msg.textContent = "La bóveda está bloqueada. Abre la aplicación local y desbloquéala para poder autocompletar credenciales.";
  msg.style.marginBottom = "8px";

  const actions = document.createElement("div");
  actions.style.display = "flex";
  actions.style.gap = "8px";
  actions.style.justifyContent = "flex-end";

  const openBtn = document.createElement("button");
  openBtn.textContent = "Abrir KuchenLock";
  openBtn.style.background = "#2563eb";
  openBtn.style.color = "#f9fafb";
  openBtn.style.border = "none";
  openBtn.style.borderRadius = "999px";
  openBtn.style.padding = "4px 12px";
  openBtn.style.cursor = "pointer";
  openBtn.style.fontSize = "12px";
  openBtn.onclick = () => {
    try {
      window.open("http://127.0.0.1:5000/", "_blank");
    } catch (e) {}
  };

  const closeBtn = document.createElement("button");
  closeBtn.textContent = "✕";
  closeBtn.style.background = "transparent";
  closeBtn.style.color = "#9ca3af";
  closeBtn.style.border = "none";
  closeBtn.style.cursor = "pointer";
  closeBtn.style.fontSize = "12px";
  closeBtn.onclick = () => {
    banner.remove();
  };

  actions.appendChild(closeBtn);
  actions.appendChild(openBtn);

  banner.appendChild(title);
  banner.appendChild(msg);
  banner.appendChild(actions);

  document.body.appendChild(banner);
}

function showAutofillPrompt(domain, proposedUser, onAccept, onCancel) {
  const existing = document.getElementById("kuchenlock-autofill-prompt");
  if (existing) existing.remove();

  const banner = document.createElement("div");
  banner.id = "kuchenlock-autofill-prompt";
  banner.style.position = "fixed";
  banner.style.bottom = "16px";
  banner.style.right = "16px";
  banner.style.zIndex = "2147483647";
  banner.style.background = "#020617";
  banner.style.color = "#f9fafb";
  banner.style.padding = "12px 16px";
  banner.style.borderRadius = "8px";
  banner.style.boxShadow = "0 4px 12px rgba(0,0,0,0.3)";
  banner.style.fontFamily = "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
  banner.style.fontSize = "13px";
  banner.style.maxWidth = "340px";

  const title = document.createElement("div");
  title.textContent = "KuchenLock";
  title.style.fontWeight = "600";
  title.style.marginBottom = "4px";

  const msg = document.createElement("div");
  msg.textContent =
    "Se han encontrado credenciales guardadas para esta web." +
    "\n" +
    "Dominio: " +
    domain +
    (proposedUser ? "\nUsuario: " + proposedUser : "");
  msg.style.whiteSpace = "pre-line";
  msg.style.marginBottom = "8px";

  const actions = document.createElement("div");
  actions.style.display = "flex";
  actions.style.gap = "8px";
  actions.style.justifyContent = "flex-end";

  const cancelBtn = document.createElement("button");
  cancelBtn.textContent = "Ahora no";
  cancelBtn.style.background = "transparent";
  cancelBtn.style.color = "#9ca3af";
  cancelBtn.style.border = "1px solid #374151";
  cancelBtn.style.borderRadius = "999px";
  cancelBtn.style.padding = "4px 10px";
  cancelBtn.style.cursor = "pointer";
  cancelBtn.style.fontSize = "12px";
  cancelBtn.onclick = () => {
    banner.remove();
    if (onCancel) onCancel();
  };

  const fillBtn = document.createElement("button");
  fillBtn.textContent = "Rellenar desde KuchenLock";
  fillBtn.style.background = "#2563eb";
  fillBtn.style.color = "#f9fafb";
  fillBtn.style.border = "none";
  fillBtn.style.borderRadius = "999px";
  fillBtn.style.padding = "4px 12px";
  fillBtn.style.cursor = "pointer";
  fillBtn.style.fontSize = "12px";
  fillBtn.onclick = () => {
    banner.remove();
    if (onAccept) onAccept();
  };

  actions.appendChild(cancelBtn);
  actions.appendChild(fillBtn);

  banner.appendChild(title);
  banner.appendChild(msg);
  banner.appendChild(actions);

  document.body.appendChild(banner);
}

function showSavePrompt(domain, username, onSave, onNeverAsk) {
  const existing = document.getElementById("kuchenlock-save-prompt");
  if (existing) existing.remove();

  const banner = document.createElement("div");
  banner.id = "kuchenlock-save-prompt";
  banner.style.position = "fixed";
  banner.style.bottom = "16px";
  banner.style.right = "16px";
  banner.style.zIndex = "2147483647";
  banner.style.background = "#020617";
  banner.style.color = "#f9fafb";
  banner.style.padding = "12px 16px";
  banner.style.borderRadius = "8px";
  banner.style.boxShadow = "0 4px 12px rgba(0,0,0,0.3)";
  banner.style.fontFamily = "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
  banner.style.fontSize = "13px";
  banner.style.maxWidth = "360px";

  const title = document.createElement("div");
  title.textContent = "KuchenLock";
  title.style.fontWeight = "600";
  title.style.marginBottom = "4px";

  const msg = document.createElement("div");
  msg.textContent =
    "¿Guardar estas credenciales en tu bóveda local de KuchenLock?" +
    "\n" +
    "Dominio: " +
    domain +
    (username ? "\nUsuario: " + username : "");
  msg.style.whiteSpace = "pre-line";
  msg.style.marginBottom = "8px";

  const hint = document.createElement("div");
  hint.textContent = "Si eliges 'No volver a preguntar', no se volverá a mostrar este aviso para esta cuenta en esta web.";
  hint.style.fontSize = "11px";
  hint.style.color = "#9ca3af";
  hint.style.marginBottom = "8px";

  const actions = document.createElement("div");
  actions.style.display = "flex";
  actions.style.gap = "8px";
  actions.style.justifyContent = "flex-end";

  const neverBtn = document.createElement("button");
  neverBtn.textContent = "No volver a preguntar";
  neverBtn.style.background = "transparent";
  neverBtn.style.color = "#9ca3af";
  neverBtn.style.border = "1px solid #374151";
  neverBtn.style.borderRadius = "999px";
  neverBtn.style.padding = "4px 10px";
  neverBtn.style.cursor = "pointer";
  neverBtn.style.fontSize = "12px";
  neverBtn.onclick = () => {
    banner.remove();
    if (onNeverAsk) onNeverAsk();
  };

  const saveBtn = document.createElement("button");
  saveBtn.textContent = "Guardar en KuchenLock";
  saveBtn.style.background = "#22c55e";
  saveBtn.style.color = "#022c22";
  saveBtn.style.border = "none";
  saveBtn.style.borderRadius = "999px";
  saveBtn.style.padding = "4px 12px";
  saveBtn.style.cursor = "pointer";
  saveBtn.style.fontSize = "12px";
  saveBtn.onclick = () => {
    banner.remove();
    if (onSave) onSave();
  };

  actions.appendChild(neverBtn);
  actions.appendChild(saveBtn);

  banner.appendChild(title);
  banner.appendChild(msg);
  banner.appendChild(hint);
  banner.appendChild(actions);

  document.body.appendChild(banner);
}

function attachToForm(form) {
  if (form.__kuchenlock_hooked) return;
  form.__kuchenlock_hooked = true;

  console.log("[KuchenLock] Hookeando formulario de login en página:", window.location.href);

  // Intentar autocompletar desde la bóveda local cuando el usuario enfoca un campo de contraseña
  form.addEventListener(
    "focusin",
    (event) => {
      try {
        const target = event.target;
        console.log(
          "[KuchenLock] focusin detectado en elemento",
          target && target.tagName,
          "type=",
          target && target.getAttribute("type")
        );

        if (!target || target.tagName !== "INPUT") return;

        const type = (target.getAttribute("type") || "").toLowerCase();
        if (type !== "password") return;

        if (form.__kuchenlock_autofillRequested) return;
        form.__kuchenlock_autofillRequested = true;

        const domain = window.location.hostname;
        chrome.runtime.sendMessage(
          {
            type: "GET_CREDENTIALS",
            payload: { domain },
          },
          (response) => {
            try {
              if (chrome.runtime && chrome.runtime.lastError) {
                console.warn("[KuchenLock] Error en runtime.sendMessage GET_CREDENTIALS:", chrome.runtime.lastError.message);
              }

              console.log("[KuchenLock] Respuesta GET_CREDENTIALS:", response);

              if (!response || !response.ok || !response.data) {
                return;
              }

              if (response.data && response.data.error === "vault_locked") {
                console.warn("[KuchenLock] La bóveda está bloqueada, no se puede autocompletar.");
                showVaultLockedBanner();
                return;
              }
              const entries = Array.isArray(response.data.entries)
                ? response.data.entries
                : [];
              if (!entries.length) {
                return;
              }

              const entry = entries[0]; // versión simple: cogemos la primera coincidencia
              const passwordInput = target;
              const userInput = guessUsernameField(form);

              const proposedUser = entry.username || "";

              showAutofillPrompt(
                domain,
                proposedUser,
                () => {
                  if (userInput && !userInput.value && entry.username) {
                    userInput.value = entry.username;
                  }
                  if (passwordInput && !passwordInput.value && entry.password) {
                    passwordInput.value = entry.password;
                  }

                  console.log(
                    "[KuchenLock] Autocompletado aplicado desde la bóveda para dominio",
                    domain
                  );
                },
                () => {
                  console.log(
                    "[KuchenLock] Autocompletado cancelado por el usuario para dominio",
                    domain
                  );
                }
              );
            } catch (e) {
              console.warn("[KuchenLock] Error procesando respuesta de autocompletado", e);
            }
          }
        );
      } catch (e) {
        console.warn("[KuchenLock] Error al solicitar autocompletado", e);
      }
    },
    true
  );

  form.addEventListener(
    "submit",
    (event) => {
      try {
        const passwordInput = form.querySelector('input[type="password"]');
        if (!passwordInput) return;

        const password = passwordInput.value || "";
        if (!password) return; // no molestamos si no hay contraseña

        const userInput = guessUsernameField(form);
        const username = userInput && userInput.value ? userInput.value : "";

        const url = window.location.href;
        const domain = window.location.hostname;

        // Clave única por dominio+usuario para controlar recordatorios
        const key = domain + "::" + (username || "");

        try {
          chrome.storage.local.get([
            "kuchenlock_savedCreds",
            "kuchenlock_neverAsk",
          ], (data) => {
            const savedMap = data && data.kuchenlock_savedCreds ? data.kuchenlock_savedCreds : {};
            const neverAskMap = data && data.kuchenlock_neverAsk ? data.kuchenlock_neverAsk : {};

            if (neverAskMap[key]) {
              console.log("[KuchenLock] El usuario eligió no guardar para", key, "- no se pregunta más.");
              return;
            }

            if (savedMap[key]) {
              console.log("[KuchenLock] Credenciales ya guardadas para", key, "- no se vuelve a preguntar.");
              return;
            }

            showSavePrompt(
              domain,
              username,
              () => {
                // Guardar en la bóveda
                const newMap = Object.assign({}, savedMap, { [key]: true });
                chrome.storage.local.set({ kuchenlock_savedCreds: newMap });

                chrome.runtime.sendMessage(
                  {
                    type: "SAVE_CREDENTIALS",
                    payload: {
                      domain,
                      url,
                      service_name: document.title || domain,
                      username,
                      password,
                      notes: "Guardado automáticamente desde " + url,
                      tags: ["auto"],
                    },
                  },
                  (response) => {
                    // Podemos mostrar un pequeño aviso en consola; la UX visual se puede mejorar más adelante.
                    if (!response || !response.ok) {
                      console.warn("KuchenLock: error al guardar credenciales", response);
                    } else {
                      console.log("KuchenLock: credenciales guardadas", response);
                    }
                  }
                );
              },
              () => {
                // No volver a preguntar para esta cuenta en esta web
                const newNeverAsk = Object.assign({}, neverAskMap, { [key]: true });
                chrome.storage.local.set({ kuchenlock_neverAsk: newNeverAsk });
              }
            );
          });
        } catch (storageError) {
          console.warn("[KuchenLock] Error usando chrome.storage.local", storageError);
        }
      } catch (e) {
        console.warn("KuchenLock content script error", e);
      }
    },
    true
  );
}

function scanForLoginForms() {
  const forms = document.querySelectorAll("form");
  forms.forEach((form) => {
    if (form.querySelector('input[type="password"]')) {
      attachToForm(form);
    }
  });
}

// Escanear al cargar
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", scanForLoginForms);
} else {
  scanForLoginForms();
}

// Por si se añaden formularios dinámicamente
const observer = new MutationObserver(() => {
  scanForLoginForms();
});

observer.observe(document.documentElement || document.body, {
  childList: true,
  subtree: true,
});
