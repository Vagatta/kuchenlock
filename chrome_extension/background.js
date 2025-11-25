// Service worker de la extensión KuchenLock

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "SAVE_CREDENTIALS") {
    const payload = message.payload || {};

    fetch("http://127.0.0.1:5000/api/entries", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        service_name: payload.service_name || payload.domain || payload.url || "(sin nombre)",
        username: payload.username || "",
        password: payload.password || "",
        url: payload.url || "",
        notes: payload.notes || "",
        tags: payload.tags || [],
        favorite: false,
      }),
    })
      .then((res) => res.json().catch(() => ({})))
      .then((data) => {
        sendResponse({ ok: true, data });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: String(err) });
      });

    // Indicar que responderemos de forma asíncrona
    return true;
  }

  if (message && message.type === "GET_CREDENTIALS") {
    const payload = message.payload || {};
    const domain = payload.domain || "";
    const query = domain ? "?domain=" + encodeURIComponent(domain) : "";

    fetch("http://127.0.0.1:5000/api/entries" + query, {
      method: "GET",
    })
      .then((res) => res.json().catch(() => ({})))
      .then((data) => {
        sendResponse({ ok: true, data });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: String(err) });
      });

    // También respondemos de forma asíncrona aquí
    return true;
  }
});
