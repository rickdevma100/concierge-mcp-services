const badgeEl = document.getElementById("status-badge");
const deviceEl = document.getElementById("device-label");
const lastSyncEl = document.getElementById("last-sync");
const pendingEl = document.getElementById("pending-count");
const lastBatchEl = document.getElementById("last-batch");
const feedbackEl = document.getElementById("feedback");
const syncBtn = document.getElementById("sync-now-btn");
const optionsBtn = document.getElementById("options-btn");
const backfillBtns = Array.from(document.querySelectorAll(".backfill-btn"));

function setBusy(busy) {
  syncBtn.disabled = busy;
  backfillBtns.forEach((b) => { b.disabled = busy; });
}

function showFeedback(text, kind = "") {
  feedbackEl.hidden = !text;
  feedbackEl.textContent = text || "";
  feedbackEl.className = `status-box ${kind}`.trim();
}

async function refreshStatus() {
  const res = await chrome.runtime.sendMessage({ type: "GET_STATUS" });
  if (!res || !res.ok) return;

  deviceEl.textContent = res.deviceLabel || "Chrome";
  pendingEl.textContent = String(res.pendingCount || 0);
  lastSyncEl.textContent = res.lastSyncedAtMs
    ? new Date(res.lastSyncedAtMs).toLocaleString()
    : "Never";

  if (!res.configured) {
    badgeEl.textContent = "Not Configured";
    badgeEl.className = "badge warn";
    showFeedback("Open Settings to enter your Tenant URL and Browsing Ingest Token.");
  } else if (res.lastError) {
    badgeEl.textContent = "Error";
    badgeEl.className = "badge err";
    showFeedback(res.lastError, "err");
  } else if (!res.enabled) {
    badgeEl.textContent = "Paused";
    badgeEl.className = "badge warn";
    showFeedback("");
  } else {
    badgeEl.textContent = `Every ${res.syncIntervalMinutes}m`;
    badgeEl.className = "badge ok";
    showFeedback("");
  }

  if (res.lastSyncResult) {
    const r = res.lastSyncResult;
    lastBatchEl.textContent = `+${r.inserted_visits} new, ${r.duplicate_visits} dup, ${
      (r.client_filtered || 0) + (r.filtered_out || 0)
    } filtered`;
  } else {
    lastBatchEl.textContent = "—";
  }

  setBusy(Boolean(res.syncInFlight) || !res.configured);
}

syncBtn.addEventListener("click", async () => {
  setBusy(true);
  showFeedback("Syncing browsing history...");
  const res = await chrome.runtime.sendMessage({ type: "SYNC_NOW" });
  if (res?.ok) {
    showFeedback(`Synced +${res.result.inserted_visits} new visits (${res.result.pages_embedded} pages embedded).`, "ok");
  } else {
    showFeedback(res?.error || "Sync failed", "err");
  }
  await refreshStatus();
});

for (const btn of backfillBtns) {
  btn.addEventListener("click", async () => {
    const days = Number(btn.dataset.days || 7);
    setBusy(true);
    showFeedback(`Backfilling last ${days} days...`);
    const res = await chrome.runtime.sendMessage({ type: "BACKFILL", days });
    if (res?.ok) {
      showFeedback(
        `Backfill (${days}d) done: +${res.result.inserted_visits} new visits, ${res.result.pages_embedded} pages embedded.`,
        "ok",
      );
    } else {
      showFeedback(res?.error || "Backfill failed", "err");
    }
    await refreshStatus();
  });
}

optionsBtn.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

refreshStatus();
