const connPill = document.getElementById("connPill");
const chainPill = document.getElementById("chainPill");
const toggleBtn = document.getElementById("toggleBtn");

function renderState(state) {
  if (!state || !state.online) {
    connPill.textContent = "Offline";
    connPill.className = "pill bad";
    chainPill.textContent = "Unavailable";
    chainPill.className = "pill bad";
    toggleBtn.textContent = "Backend Offline";
    toggleBtn.className = "toggle-btn off";
    toggleBtn.disabled = true;
    return;
  }

  connPill.textContent = "Connected";
  connPill.className = "pill ok";

  chainPill.textContent = state.chainValid ? "Verified" : "Tampered";
  chainPill.className = state.chainValid ? "pill ok" : "pill bad";

  toggleBtn.disabled = false;
  if (state.enabled) {
    toggleBtn.textContent = "● GUARD: ON";
    toggleBtn.className = "toggle-btn on";
  } else {
    toggleBtn.textContent = "○ GUARD: OFF";
    toggleBtn.className = "toggle-btn off";
  }
}

chrome.runtime.sendMessage({ type: "SYNC_STATUS" }, (state) => {
  renderState(state);
});

toggleBtn.addEventListener("click", () => {
  toggleBtn.disabled = true;
  chrome.runtime.sendMessage({ type: "TOGGLE_GUARD" }, (state) => {
    renderState(state);
  });
});
