(() => {
  let guardEnabled = true;

  // Initialize local cached state from background sync
  chrome.storage.local.get(["guardState"], (items) => {
    if (items?.guardState && typeof items.guardState.enabled === "boolean") {
      guardEnabled = items.guardState.enabled;
    }
  });

  chrome.runtime.sendMessage({ type: "SYNC_STATUS" }, (state) => {
    if (chrome.runtime.lastError) return;
    if (state && typeof state.enabled === "boolean") {
      guardEnabled = state.enabled;
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.guardState?.newValue) {
      guardEnabled = Boolean(changes.guardState.newValue.enabled);
    }
  });

  function detectSurface() {
    const host = window.location.hostname.toLowerCase();
    if (host.includes("google.") && !host.startsWith("gemini.")) return "search";
    if (host.includes("bing.") || host.includes("duckduckgo.")) return "search";
    return "ai";
  }

  function showWarningToast(result, contextLabel = "pasted text") {
    const existing = document.getElementById("self-cyber-home-toast-host");
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = "self-cyber-home-toast-host";
    host.style.cssText =
      "position:fixed;right:20px;bottom:20px;z-index:2147483647;max-width:380px;font-family:system-ui,-apple-system,Segoe UI,sans-serif;";

    const shadow = host.attachShadow({ mode: "open" });
    const isHigh = result.risk_level === "high";
    const accent = isHigh ? "#ef4444" : "#f59e0b";
    const codes =
      (result.reason_codes || []).join(", ") ||
      (result.reasons || []).join(", ") ||
      "SUSPICIOUS_CONTENT";

    const wrapper = document.createElement("div");
    wrapper.style.cssText = `
      background: #0f1624;
      color: #e6edf7;
      border: 1px solid ${accent};
      border-left: 5px solid ${accent};
      border-radius: 12px;
      padding: 14px 16px;
      box-shadow: 0 16px 38px rgba(0, 0, 0, 0.55);
      display: flex;
      flex-direction: column;
      gap: 10px;
      font-size: 13px;
      line-height: 1.45;
    `;

    const header = document.createElement("div");
    header.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:10px;";

    const title = document.createElement("strong");
    title.style.cssText = `color:${accent};font-size:13.5px;letter-spacing:0.02em;`;
    title.textContent = `🛡️ Self Cyber Home: ${String(result.risk_level).toUpperCase()} RISK`;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "✕";
    closeBtn.style.cssText =
      "background:transparent;border:none;color:#8b9bb4;cursor:pointer;font-size:14px;padding:2px 6px;";
    closeBtn.addEventListener("click", () => host.remove());

    header.appendChild(title);
    header.appendChild(closeBtn);

    const body = document.createElement("div");
    body.style.cssText = "color:#cbd5e1;";
    body.textContent = `Action: ${String(result.action).toUpperCase()} — Detected ${codes} in ${contextLabel}.`;

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;align-items:center;";

    if (result.redacted_text) {
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.textContent = "Copy Redacted Text";
      copyBtn.style.cssText = `
        background: #1e293b;
        color: #38bdf8;
        border: 1px solid #334155;
        border-radius: 7px;
        padding: 6px 11px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      `;
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(result.redacted_text);
          copyBtn.textContent = "Copied Safe Version!";
          copyBtn.style.color = "#10b981";
        } catch {
          copyBtn.textContent = "Clipboard denied";
        }
      });
      actions.appendChild(copyBtn);
    }

    wrapper.appendChild(header);
    wrapper.appendChild(body);
    wrapper.appendChild(actions);
    shadow.appendChild(wrapper);
    document.documentElement.appendChild(host);

    setTimeout(() => {
      if (host.isConnected) host.remove();
    }, 12000);
  }

  // Capture-phase listener so rich editors (ChatGPT / Gemini / Perplexity) never swallow paste events
  window.addEventListener(
    "paste",
    (event) => {
      if (!guardEnabled) return;
      const pasted = event.clipboardData?.getData("text/plain");
      if (!pasted || !pasted.trim()) return;

      const surface = detectSurface();
      chrome.runtime.sendMessage(
        { type: "CHECK_PASTE", text: pasted, surface },
        (response) => {
          if (chrome.runtime.lastError || !response) return;
          if (!response.enabled || !response.result) return;
          const { result } = response;
          if (result.risk_level && result.risk_level !== "low") {
            showWarningToast(
              result,
              surface === "search" ? "pasted search query" : "pasted text"
            );
          }
        }
      );
    },
    true
  );

  // Check submitted search queries when guard is ON
  window.addEventListener(
    "submit",
    (event) => {
      if (!guardEnabled) return;
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const input = form.querySelector(
        'input[type="search"], input[name="q"], textarea[name="q"]'
      );
      const query = input?.value?.trim();
      if (!query) return;

      chrome.runtime.sendMessage(
        { type: "CHECK_PASTE", text: query, surface: "search" },
        (response) => {
          if (chrome.runtime.lastError || !response) return;
          if (!response.enabled || !response.result) return;
          const { result } = response;
          if (result.risk_level && result.risk_level !== "low") {
            showWarningToast(result, "submitted search query");
          }
        }
      );
    },
    true
  );

  // Warn on risky external link clicks when guard is ON
  window.addEventListener(
    "click",
    (event) => {
      if (!guardEnabled) return;
      const anchor = event.target?.closest?.("a[href]");
      if (!anchor) return;
      const href = anchor.getAttribute("href");
      if (!href || href.startsWith("#")) return;

      let resolvedHref = href;
      try {
        resolvedHref = new URL(href, window.location.href).href;
        const parsed = new URL(resolvedHref);
        if (parsed.origin === window.location.origin) return;
      } catch {
        // Keep raw href for guardrail inspection (e.g., javascript:/malformed)
      }

      chrome.runtime.sendMessage(
        { type: "CHECK_URL", url: resolvedHref },
        (response) => {
          if (chrome.runtime.lastError || !response) return;
          if (!response.enabled || !response.result) return;
          const { result } = response;
          if (result.risk_level && result.risk_level !== "low") {
            showWarningToast(result, "clicked link");
          }
        }
      );
    },
    true
  );
})();
