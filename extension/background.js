const API_BASE = "http://127.0.0.1:8000";

async function updateBadge(enabled, online) {
  if (!online) {
    await chrome.action.setBadgeText({ text: "OFFL" });
    await chrome.action.setBadgeBackgroundColor({ color: "#ef4444" });
    return;
  }
  await chrome.action.setBadgeText({ text: enabled ? "ON" : "OFF" });
  await chrome.action.setBadgeBackgroundColor({
    color: enabled ? "#10b981" : "#6b7280",
  });
}

async function syncGuardStatus() {
  try {
    const res = await fetch(`${API_BASE}/api/guard/status`, { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const enabled = Boolean(data.enabled);

    let chainValid = true;
    try {
      const verifyRes = await fetch(`${API_BASE}/api/audit/verify`, { cache: "no-store" });
      if (verifyRes.ok) {
        const verifyData = await verifyRes.json();
        chainValid = Boolean(verifyData.valid);
      }
    } catch {
      // keep default
    }

    const state = {
      enabled,
      online: true,
      chainValid,
      updatedAt: data.updated_at || new Date().toISOString(),
    };
    await chrome.storage.local.set({ guardState: state });
    await updateBadge(enabled, true);
    return state;
  } catch {
    const fallback = {
      enabled: false,
      online: false,
      chainValid: false,
      updatedAt: new Date().toISOString(),
    };
    await chrome.storage.local.set({ guardState: fallback });
    await updateBadge(false, false);
    return fallback;
  }
}

chrome.runtime.onInstalled.addListener(() => {
  syncGuardStatus();
  chrome.alarms.create("syncGuardState", { periodInMinutes: 0.5 });
});

chrome.runtime.onStartup.addListener(() => {
  syncGuardStatus();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "syncGuardState") {
    syncGuardStatus();
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "SYNC_STATUS") {
    syncGuardStatus().then(sendResponse);
    return true;
  }

  if (message?.type === "TOGGLE_GUARD") {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/guard/toggle`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ actor: "extension" }),
        });
        if (!res.ok) throw new Error("Toggle failed");
        const state = await syncGuardStatus();
        sendResponse(state);
      } catch {
        const state = await syncGuardStatus();
        sendResponse(state);
      }
    })();
    return true;
  }

  if (message?.type === "CHECK_PASTE") {
    (async () => {
      const current = await syncGuardStatus();
      if (!current.online || !current.enabled) {
        sendResponse({ enabled: false, skipped: true });
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/api/check/text`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text: String(message.text || ""),
            surface: message.surface === "search" ? "search" : "ai",
          }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const result = await res.json();
        sendResponse({ enabled: true, result });
      } catch {
        sendResponse({ enabled: false, error: true });
      }
    })();
    return true;
  }

  if (message?.type === "CHECK_URL") {
    (async () => {
      const current = await syncGuardStatus();
      if (!current.online || !current.enabled) {
        sendResponse({ enabled: false, skipped: true });
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/api/check/url`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: String(message.url || "") }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const result = await res.json();
        sendResponse({ enabled: true, result });
      } catch {
        sendResponse({ enabled: false, error: true });
      }
    })();
    return true;
  }

  return false;
});
