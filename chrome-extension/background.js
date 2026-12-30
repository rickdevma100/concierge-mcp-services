import { DEFAULT_DENYLIST_DOMAINS, normalizeDenylist, sanitizeUrl } from "./sanitizer.js";

const ALARM_NAME = "concierge-history-sync";
const BATCH_SIZE = 200;
const MAX_PENDING_QUEUE = 10000;
const DEFAULT_SETTINGS = {
  tenantUrl: "",
  apiToken: "",
  deviceLabel: "Chrome",
  syncIntervalMinutes: 15,
  enabled: true,
  denylistDomains: DEFAULT_DENYLIST_DOMAINS,
};

let syncInFlight = false;

async function getSettings() {
  const stored = await chrome.storage.local.get(["settings"]);
  return { ...DEFAULT_SETTINGS, ...(stored.settings || {}) };
}

async function getSyncState() {
  const stored = await chrome.storage.local.get([
    "lastSyncedAtMs",
    "pendingVisits",
    "lastSyncResult",
    "lastError",
    "lastSyncAttemptAt",
  ]);
  return {
    lastSyncedAtMs: stored.lastSyncedAtMs || 0,
    pendingVisits: Array.isArray(stored.pendingVisits) ? stored.pendingVisits : [],
    lastSyncResult: stored.lastSyncResult || null,
    lastError: stored.lastError || null,
    lastSyncAttemptAt: stored.lastSyncAttemptAt || null,
  };
}

function cleanBaseUrl(url) {
  return String(url || "").trim().replace(/\/+$/, "");
}

function buildHeaders(apiToken) {
  return {
    "Authorization": `Bearer ${apiToken}`,
    "Content-Type": "application/json",
    "ngrok-skip-browser-warning": "true",
  };
}

async function configureAlarm() {
  const settings = await getSettings();
  await chrome.alarms.clear(ALARM_NAME);
  if (settings.enabled && settings.tenantUrl && settings.apiToken) {
    const period = Math.max(5, Math.min(1440, Number(settings.syncIntervalMinutes) || 15));
    chrome.alarms.create(ALARM_NAME, { periodInMinutes: period });
  }
}

async function collectSanitizedVisits(startTimeMs, endTimeMs, settings) {
  const denylistSet = normalizeDenylist(settings.denylistDomains);
  const historyItems = await chrome.history.search({
    text: "",
    startTime: startTimeMs,
    endTime: endTimeMs,
    maxResults: 5000,
  });

  const collected = [];
  let clientFiltered = 0;

  for (const item of historyItems) {
    if (!item.url) continue;
    const sanitized = sanitizeUrl(item.url, denylistSet);
    if (!sanitized) {
      clientFiltered += 1;
      continue;
    }

    let visits = [];
    try {
      visits = await chrome.history.getVisits({ url: item.url });
    } catch {
      continue;
    }

    for (const v of visits) {
      const vt = Number(v.visitTime || 0);
      if (vt < startTimeMs || vt > endTimeMs) continue;
      collected.push({
        url: sanitized.url,
        title: String(item.title || "").slice(0, 500),
        visited_at: new Date(vt).toISOString(),
        transition_type: String(v.transition || "link"),
        device_label: settings.deviceLabel || "Chrome",
        client_visit_key: `chrome:${v.visitId}`,
      });
    }
  }

  collected.sort((a, b) => a.visited_at.localeCompare(b.visited_at));
  return { visits: collected, clientFiltered };
}

function mergePendingQueue(existing, incoming) {
  const seen = new Set(existing.map((v) => `${v.device_label}|${v.client_visit_key}`));
  const merged = [...existing];
  for (const v of incoming) {
    const key = `${v.device_label}|${v.client_visit_key}`;
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(v);
    }
  }
  if (merged.length > MAX_PENDING_QUEUE) {
    return merged.slice(merged.length - MAX_PENDING_QUEUE);
  }
  return merged;
}

async function flushQueue(settings, queue) {
  const baseUrl = cleanBaseUrl(settings.tenantUrl);
  const endpoint = `${baseUrl}/api/browsing/visits`;

  let remaining = [...queue];
  const totals = {
    sent: 0,
    inserted_visits: 0,
    duplicate_visits: 0,
    filtered_out: 0,
    pages_embedded: 0,
  };

  while (remaining.length > 0) {
    const batch = remaining.slice(0, BATCH_SIZE);
    const resp = await fetch(endpoint, {
      method: "POST",
      headers: buildHeaders(settings.apiToken),
      body: JSON.stringify({
        device_label: settings.deviceLabel || "Chrome",
        visits: batch,
      }),
    });

    if (!resp.ok) {
      const detail = await resp.text().catch(() => "");
      throw new Error(`HTTP ${resp.status}: ${detail.slice(0, 200)}`);
    }

    const data = await resp.json();
    totals.sent += batch.length;
    totals.inserted_visits += Number(data.inserted_visits || 0);
    totals.duplicate_visits += Number(data.duplicate_visits || 0);
    totals.filtered_out += Number(data.filtered_out || 0);
    totals.pages_embedded += Number(data.pages_embedded || 0);

    remaining = remaining.slice(batch.length);
    await chrome.storage.local.set({ pendingVisits: remaining });
  }

  return totals;
}

async function runSync({ mode = "incremental", backfillDays = 0 } = {}) {
  if (syncInFlight) {
    return { ok: false, error: "Sync already in progress" };
  }
  syncInFlight = true;
  const attemptAt = new Date().toISOString();

  try {
    const settings = await getSettings();
    if (!settings.tenantUrl || !settings.apiToken) {
      throw new Error("Configure Tenant URL and API Token in Extension Settings first.");
    }
    if (!settings.enabled && mode === "alarm") {
      return { ok: true, skipped: true };
    }

    const state = await getSyncState();
    const nowMs = Date.now();
    let startTimeMs;

    if (mode === "backfill" && backfillDays > 0) {
      startTimeMs = nowMs - backfillDays * 24 * 60 * 60 * 1000;
    } else if (state.lastSyncedAtMs > 0) {
      // 2-minute overlap for clock/write safety; server deduplicates by client_visit_key
      startTimeMs = Math.max(0, state.lastSyncedAtMs - 2 * 60 * 1000);
    } else {
      // First automatic sync defaults to last 24 hours (user can trigger 7/14/30d backfill explicitly)
      startTimeMs = nowMs - 24 * 60 * 60 * 1000;
    }

    const { visits, clientFiltered } = await collectSanitizedVisits(startTimeMs, nowMs, settings);
    const mergedQueue = mergePendingQueue(state.pendingVisits, visits);
    await chrome.storage.local.set({
      pendingVisits: mergedQueue,
      lastSyncAttemptAt: attemptAt,
    });

    const totals = await flushQueue(settings, mergedQueue);
    const result = {
      ...totals,
      client_filtered: clientFiltered,
      mode,
      completed_at: new Date().toISOString(),
    };

    const nextWatermark = mode === "backfill" ? Math.max(state.lastSyncedAtMs, nowMs) : nowMs;
    await chrome.storage.local.set({
      lastSyncedAtMs: nextWatermark,
      lastSyncResult: result,
      lastError: null,
      lastSyncAttemptAt: attemptAt,
    });

    return { ok: true, result };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await chrome.storage.local.set({
      lastError: message,
      lastSyncAttemptAt: attemptAt,
    });
    return { ok: false, error: message };
  } finally {
    syncInFlight = false;
  }
}

async function testConnection(overrideSettings) {
  const settings = { ...(await getSettings()), ...(overrideSettings || {}) };
  const baseUrl = cleanBaseUrl(settings.tenantUrl);
  if (!baseUrl || !settings.apiToken) {
    return { ok: false, error: "Tenant URL and API Token are required." };
  }
  try {
    const resp = await fetch(`${baseUrl}/api/browsing/health`, {
      method: "GET",
      headers: buildHeaders(settings.apiToken),
    });
    if (!resp.ok) {
      const detail = await resp.text().catch(() => "");
      return { ok: false, error: `HTTP ${resp.status}: ${detail.slice(0, 200)}` };
    }
    const data = await resp.json();
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

chrome.runtime.onInstalled.addListener(() => {
  configureAlarm();
});

chrome.runtime.onStartup.addListener(() => {
  configureAlarm();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    runSync({ mode: "alarm" });
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg.type === "GET_STATUS") {
      const [settings, state] = await Promise.all([getSettings(), getSyncState()]);
      sendResponse({
        ok: true,
        configured: Boolean(settings.tenantUrl && settings.apiToken),
        enabled: settings.enabled,
        tenantUrl: settings.tenantUrl,
        deviceLabel: settings.deviceLabel,
        syncIntervalMinutes: settings.syncIntervalMinutes,
        pendingCount: state.pendingVisits.length,
        lastSyncedAtMs: state.lastSyncedAtMs,
        lastSyncResult: state.lastSyncResult,
        lastError: state.lastError,
        syncInFlight,
      });
      return;
    }

    if (msg.type === "SYNC_NOW") {
      sendResponse(await runSync({ mode: "manual" }));
      return;
    }

    if (msg.type === "BACKFILL") {
      const days = Math.max(1, Math.min(90, Number(msg.days) || 7));
      sendResponse(await runSync({ mode: "backfill", backfillDays: days }));
      return;
    }

    if (msg.type === "TEST_CONNECTION") {
      sendResponse(await testConnection(msg.settings));
      return;
    }

    if (msg.type === "RELOAD_SCHEDULE") {
      await configureAlarm();
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: "Unknown message type" });
  })();
  return true;
});
