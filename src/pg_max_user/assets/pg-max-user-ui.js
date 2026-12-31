(() => {
  if (window.__PG_MAX_USER_UI_LOADED__) return;
  window.__PG_MAX_USER_UI_LOADED__ = true;

  const TAG_RE = /(?:^|\s)\[max_ip:(\d+)\](?=\s|$)/gi;
  const TAG_EXTRACT_RE = /(?:^|\s)\[max_ip:(\d+)\](?=\s|$)/i;
  const MAX_NOTE_LEN = 500;
  const userMaxIpCache = new Map();

  function extractMaxIp(note) {
    if (typeof note !== "string" || !note) return null;
    const m = note.match(TAG_EXTRACT_RE);
    if (!m) return null;
    const n = parseInt(m[1], 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  function stripMaxIp(note) {
    if (typeof note !== "string") return note;
    return note.replace(TAG_RE, " ").replace(/[ \t]{2,}/g, " ").trim();
  }

  function applyMaxIp(note, maxIp) {
    const clean = stripMaxIp(typeof note === "string" ? note : "");
    if (!Number.isFinite(maxIp) || maxIp <= 0) {
      return clean;
    }
    const tag = `[max_ip:${Math.floor(maxIp)}]`;
    if (!clean) return tag;
    const sepLen = 1;
    const maxClean = Math.max(0, MAX_NOTE_LEN - tag.length - sepLen);
    const trimmed = clean.length > maxClean ? clean.slice(0, maxClean).trimEnd() : clean;
    return trimmed ? `${trimmed} ${tag}` : tag;
  }

  function findDialogInput() {
    return document.querySelector('[role="dialog"] input[data-pg-max-user-input="1"]');
  }

  function getDialogUsername(dialog) {
    if (!dialog) return "";
    const named = dialog.querySelector('input[name="username"]');
    if (named && typeof named.value === "string" && named.value.trim()) {
      return named.value.trim();
    }
    const inputs = dialog.querySelectorAll('input[type="text"], input:not([type])');
    for (const el of inputs) {
      if (el.dataset && el.dataset.pgMaxUserInput === "1") continue;
      const v = (el.value || "").trim();
      if (v && userMaxIpCache.has(v)) return v;
    }
    return "";
  }

  function syncOpenDialogIfMatches(username, maxIp) {
    const input = findDialogInput();
    if (!input || input.dataset.userEdited === "1") return;
    const dialog = input.closest('[role="dialog"]');
    const currentUser = getDialogUsername(dialog);
    if (currentUser && currentUser === username) {
      input.value = maxIp ? String(maxIp) : "";
      input.dataset.pgUser = username;
    }
  }

  function sanitizeUserObject(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
    if (typeof obj.username !== "string" || typeof obj.note !== "string") return false;
    const maxIp = extractMaxIp(obj.note);
    if (obj.note.match(TAG_EXTRACT_RE)) {
      userMaxIpCache.set(obj.username, maxIp);
      obj.note = stripMaxIp(obj.note);
      syncOpenDialogIfMatches(obj.username, maxIp);
      return true;
    }
    userMaxIpCache.set(obj.username, null);
    syncOpenDialogIfMatches(obj.username, null);
    return false;
  }

  function sanitizePayload(data) {
    if (!data || typeof data !== "object") return false;
    let changed = false;
    if (Array.isArray(data.users)) {
      for (const u of data.users) {
        if (sanitizeUserObject(u)) changed = true;
      }
      return changed;
    }
    if (sanitizeUserObject(data)) changed = true;
    return changed;
  }

  function parseRequestUrl(input) {
    try {
      const raw = typeof input === "string" ? input : input && input.url ? input.url : "";
      return new URL(raw, window.location.origin);
    } catch {
      return null;
    }
  }

  function isUserReadPath(pathname) {
    if (!pathname.startsWith("/api/user")) return false;
    if (
      pathname.includes("/sub") ||
      pathname.includes("/usage") ||
      pathname.includes("/online_stats") ||
      pathname.includes("/counts") ||
      pathname.includes("/expired") ||
      pathname.includes("/simple")
    ) {
      return false;
    }
    return /^\/api\/(users|user\/.+)$/.test(pathname);
  }

  function isUserWritePath(pathname) {
    return (
      pathname === "/api/user" ||
      /^\/api\/user\/(by-username\/[^/]+|by-id\/\d+|[^/]+)$/.test(pathname)
    );
  }

  function cloneJsonResponse(resp, data) {
    const headers = new Headers(resp.headers);
    headers.delete("content-length");
    headers.delete("content-encoding");
    if (!headers.get("content-type")) {
      headers.set("content-type", "application/json");
    }
    return new Response(JSON.stringify(data), {
      status: resp.status,
      statusText: resp.statusText,
      headers,
    });
  }

  const origFetch = window.fetch.bind(window);
  window.fetch = async function patchedFetch(input, init) {
    const urlObj = parseRequestUrl(input);
    const method = (
      (init && init.method) ||
      (input && typeof input !== "string" && input.method) ||
      "GET"
    ).toUpperCase();

    let nextInit = init;
    let shouldSanitizeResponse = false;

    if (urlObj && urlObj.origin === window.location.origin) {
      const pathname = urlObj.pathname;

      if (method === "GET" && isUserReadPath(pathname)) {
        shouldSanitizeResponse = true;
      }

      if (
        (method === "POST" || method === "PUT") &&
        isUserWritePath(pathname) &&
        init &&
        typeof init.body === "string"
      ) {
        const uiInput = findDialogInput();
        if (uiInput) {
          try {
            const body = JSON.parse(init.body);
            const looksLikeUserForm =
              method === "POST" ||
              (body &&
                typeof body === "object" &&
                ("note" in body ||
                  "data_limit" in body ||
                  "group_ids" in body ||
                  "proxy_settings" in body));
            if (looksLikeUserForm) {
              const rawVal = (uiInput.value || "").trim();
              const parsed = /^\d+$/.test(rawVal) ? parseInt(rawVal, 10) : 0;
              const effective = Number.isFinite(parsed) && parsed > 0 ? parsed : null;
              const hadNullNote = body.note === null;
              const nextNote = applyMaxIp(body.note, effective);
              body.note = effective === null && nextNote === "" && hadNullNote ? null : nextNote;
              nextInit = Object.assign({}, init, { body: JSON.stringify(body) });
              const dialog = uiInput.closest('[role="dialog"]');
              const uname =
                (typeof body.username === "string" && body.username.trim()) ||
                getDialogUsername(dialog);
              if (uname) userMaxIpCache.set(uname, effective);
              shouldSanitizeResponse = true;
            }
          } catch {
            // Non-JSON or unexpected payload; forward untouched.
          }
        }
      }
    }

    const resp = await origFetch(input, nextInit);
    if (!shouldSanitizeResponse || !resp.ok) return resp;

    const ct = resp.headers.get("content-type") || "";
    if (!ct.includes("application/json")) return resp;

    try {
      const cloned = resp.clone();
      const data = await cloned.json();
      if (sanitizePayload(data)) {
        return cloneJsonResponse(resp, data);
      }
    } catch {
      // Leave response untouched if parsing fails.
    }
    return resp;
  };

  function findHwidFieldContainer(dialog) {
    let hwidInput = dialog.querySelector('input[name="hwid_limit"]');
    let hwidLabel = null;

    if (!hwidInput) {
      const labels = dialog.querySelectorAll("label");
      for (const lbl of labels) {
        const text = (lbl.textContent || "").trim();
        if (/hwid|سخت[\u200c ]?افزار/i.test(text)) {
          const forId = lbl.getAttribute("for");
          if (forId) {
            const target = dialog.querySelector(`#${CSS.escape(forId)}`);
            if (target && target.tagName === "INPUT") {
              hwidInput = target;
              hwidLabel = lbl;
              break;
            }
          }
          let box = lbl.parentElement;
          for (let i = 0; i < 3 && box && box !== dialog; i++) {
            const candidate = box.querySelector('input[inputmode="numeric"], input[type="number"], input');
            if (candidate && candidate.dataset.pgMaxUserInput !== "1") {
              hwidInput = candidate;
              hwidLabel = lbl;
              break;
            }
            box = box.parentElement;
          }
          if (hwidInput) break;
        }
      }
    }

    if (!hwidInput) return null;

    let wrapper = hwidInput.parentElement;
    while (wrapper && wrapper !== dialog) {
      const hasLabel = wrapper.querySelector("label") !== null;
      if (hasLabel) {
        if (!hwidLabel) hwidLabel = wrapper.querySelector("label");
        return { wrapper, hwidInput, hwidLabel };
      }
      wrapper = wrapper.parentElement;
    }
    return null;
  }

  function injectIntoDialog(dialog) {
    if (!dialog || dialog.querySelector('[data-pg-max-user-field="1"]')) return;
    // Distinguish User Create/Edit modal from Template modal by presence of note <textarea>.
    if (!dialog.querySelector("textarea")) return;

    const found = findHwidFieldContainer(dialog);
    if (!found) return;

    const { wrapper, hwidInput, hwidLabel } = found;
    const isRtl =
      document.documentElement.dir === "rtl" ||
      (hwidLabel && /[\u0600-\u06FF]/.test(hwidLabel.textContent || ""));

    const fieldDiv = document.createElement("div");
    fieldDiv.className = wrapper.className || "";
    fieldDiv.setAttribute("data-pg-max-user-field", "1");

    const label = document.createElement("label");
    label.className = hwidLabel ? hwidLabel.className : "";
    const inputId = "pg-max-user-limit-input";
    label.setAttribute("for", inputId);
    label.textContent = isRtl ? "حداکثر اتصال همزمان (IP)" : "Max Connections (IP)";

    const input = document.createElement("input");
    input.id = inputId;
    input.type = "text";
    input.inputMode = "numeric";
    input.pattern = "[0-9]*";
    input.dir = "ltr";
    input.autocomplete = "off";
    input.className = hwidInput.className || "";
    input.placeholder = isRtl ? "خالی یا ۰ = نامحدود" : "Empty or 0 = unlimited";
    input.setAttribute("data-pg-max-user-input", "1");

    const uname = getDialogUsername(dialog);
    if (uname && userMaxIpCache.has(uname)) {
      const cached = userMaxIpCache.get(uname);
      input.value = cached ? String(cached) : "";
      input.dataset.pgUser = uname;
    }

    input.addEventListener("input", () => {
      const digits = (input.value || "").replace(/\D+/g, "");
      if (input.value !== digits) input.value = digits;
      input.dataset.userEdited = "1";
    });

    const hintSource = wrapper.querySelector("p");
    const hint = document.createElement("p");
    hint.className = hintSource ? hintSource.className : "text-xs text-muted-foreground";
    hint.textContent = isRtl
      ? "خالی یا ۰ = نامحدود (تنظیم نمی‌شود). عدد ۱ یا بیشتر = حداکثر تعداد IP همزمان مجاز روی Xray."
      : "Empty or 0 = unlimited (not enforced). Set 1 or higher for max concurrent Xray IPs.";

    fieldDiv.appendChild(label);
    fieldDiv.appendChild(input);
    fieldDiv.appendChild(hint);

    wrapper.insertAdjacentElement("afterend", fieldDiv);
  }

  let rafPending = false;
  function scheduleScan() {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      const dialogs = document.querySelectorAll('[role="dialog"]');
      for (const dlg of dialogs) {
        injectIntoDialog(dlg);
      }
    });
  }

  function startObserver() {
    const observer = new MutationObserver(scheduleScan);
    observer.observe(document.body, { childList: true, subtree: true });
    scheduleScan();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver, { once: true });
  } else {
    startObserver();
  }
})();
