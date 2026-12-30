import { DEFAULT_DENYLIST_DOMAINS } from "./sanitizer.js";

const tenantUrlEl = document.getElementById("tenant-url");
const apiTokenEl = document.getElementById("api-token");
const deviceLabelEl = document.getElementById("device-label");
const syncIntervalEl = document.getElementById("sync-interval");
const syncEnabledEl = document.getElementById("sync-enabled");
const denylistEl = document.getElementById("denylist");
const saveBtn = document.getElementById("save-btn");
const testBtn = document.getElementById("test-btn");
const resetBtn = document.getElementById("reset-denylist-btn");
const statusEl = document.getElementById("status");

function showStatus(msg, kind = "") {
  statusEl.hidden = !msg;
  statusEl.textContent = msg || "";
  statusEl.className = `status-box ${kind}`.trim();
}

function parseDenylistTextarea() {
  return denylistEl.value
    .split(/\r?\n/)
    .map((line) => line.trim().toLowerCase().replace(/^\.+/, ""))
    .filter(Boolean);
}

function collectFormSettings() {
  return {
    tenantUrl: tenantUrlEl.value.trim().replace(/\/+$/, ""),
    apiToken: apiTokenEl.value.trim(),
    deviceLabel: deviceLabelEl.value.trim() || "Chrome",
    syncIntervalMinutes: Math.max(5, Math.min(1440, Number(syncIntervalEl.value) || 15)),
    enabled: syncEnabledEl.checked,
    denylistDomains: parseDenylistTextarea(),
  };
}

async function ensureOriginPermission(tenantUrl) {
  let originPattern;
  try {
    const u = new URL(tenantUrl);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && u.hostname === "localhost")) {
      throw new Error("Tenant URL must use https:// (or http://localhost for local dev).");
    }
    originPattern = `${u.origin}/*`;
  } catch (err) {
    throw new Error(err instanceof Error ? err.message : "Invalid Tenant URL");
  }

  const granted = await chrome.permissions.request({ origins: [originPattern] });
  if (!granted) {
    throw new Error(`Chrome host permission was denied for ${originPattern}.`);
  }
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(["settings"]);
  const s = {
    tenantUrl: "",
    apiToken: "",
    deviceLabel: "Chrome",
    syncIntervalMinutes: 15,
    enabled: true,
    denylistDomains: DEFAULT_DENYLIST_DOMAINS,
    ...(stored.settings || {}),
  };

  tenantUrlEl.value = s.tenantUrl;
  apiTokenEl.value = s.apiToken;
  deviceLabelEl.value = s.deviceLabel;
  syncIntervalEl.value = String(s.syncIntervalMinutes);
  syncEnabledEl.checked = Boolean(s.enabled);
  denylistEl.value = (s.denylistDomains || DEFAULT_DENYLIST_DOMAINS).join("\n");
}

saveBtn.addEventListener("click", async () => {
  try {
    const settings = collectFormSettings();
    if (!settings.tenantUrl || !settings.apiToken) {
      showStatus("Please enter both Tenant Base URL and Browsing Ingest Token.", "err");
      return;
    }
    await ensureOriginPermission(settings.tenantUrl);
    await chrome.storage.local.set({ settings });
    await chrome.runtime.sendMessage({ type: "RELOAD_SCHEDULE" });
    showStatus("Settings saved and background sync schedule updated.", "ok");
  } catch (err) {
    showStatus(err instanceof Error ? err.message : String(err), "err");
  }
});

testBtn.addEventListener("click", async () => {
  try {
    const settings = collectFormSettings();
    if (!settings.tenantUrl || !settings.apiToken) {
      showStatus("Enter Tenant Base URL and Token first.", "err");
      return;
    }
    await ensureOriginPermission(settings.tenantUrl);
    showStatus("Testing connection...");
    const res = await chrome.runtime.sendMessage({ type: "TEST_CONNECTION", settings });
    if (res?.ok) {
      showStatus(
        `Connected to tenant '${res.data.tenant}' (retention: ${res.data.retention_days} days, max batch: ${res.data.max_batch_size}).`,
        "ok",
      );
    } else {
      showStatus(res?.error || "Connection test failed.", "err");
    }
  } catch (err) {
    showStatus(err instanceof Error ? err.message : String(err), "err");
  }
});

resetBtn.addEventListener("click", () => {
  denylistEl.value = DEFAULT_DENYLIST_DOMAINS.join("\n");
  showStatus("Denylist reset to privacy defaults (click Save to apply).");
});

loadSettings();
