// Client-side privacy sanitizer & domain denylist filter (runs BEFORE any data leaves Chrome).

export const DEFAULT_DENYLIST_DOMAINS = [
  "localhost",
  "accounts.google.com",
  "login.microsoftonline.com",
  "login.live.com",
  "auth0.com",
  "okta.com",
  "1password.com",
  "bitwarden.com",
  "lastpass.com",
  "dashlane.com",
  "chase.com",
  "bankofamerica.com",
  "wellsfargo.com",
  "citibank.com",
  "hdfcbank.com",
  "icicibank.com",
  "sbi.co.in",
  "onlinesbi.sbi",
  "axisbank.com",
  "kotak.com",
  "paypal.com",
  "stripe.com",
];

const SAFE_QUERY_PARAMS = new Set([
  "q",
  "query",
  "search_query",
  "v",
  "t",
  "p",
  "page",
  "s",
  "k",
  "term",
  "tab",
]);

const BLOCKED_HOST_SUFFIXES = [".local", ".internal", ".lan", ".home", ".arpa", ".localhost"];

function isPrivateOrNonPublicIPv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d+$/.test(p))) {
    return false;
  }
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = nums;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isIPv6Literal(host) {
  return host.startsWith("[") || host.includes(":");
}

function looksLikeSecretValue(val) {
  if (!val) return false;
  if (val.length > 160) return true;
  if (val.startsWith("eyJ") && val.includes(".")) return true;
  if (/^[A-Za-z0-9_-]{40,}$/.test(val)) return true;
  return false;
}

export function normalizeDenylist(list) {
  const out = new Set();
  for (const raw of list || []) {
    const cleaned = String(raw || "").trim().toLowerCase().replace(/^\.+/, "").replace(/\.+$/, "");
    if (cleaned) out.add(cleaned);
  }
  return out;
}

export function isDomainBlocked(hostname, denylistSet) {
  const host = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!host) return true;
  if (host === "localhost") return true;
  if (BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) return true;
  if (isIPv6Literal(host)) return true; // Conservative: skip IPv6 literals on client
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return isPrivateOrNonPublicIPv4(host);
  }
  if (!host.includes(".")) return true; // Single-label intranet hosts

  for (const blocked of denylistSet) {
    if (host === blocked || host.endsWith(`.${blocked}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Validate, privacy-sanitize, and normalize a URL before syncing.
 * Returns { url, domain } or null if the URL should be dropped.
 */
export function sanitizeUrl(rawUrl, denylistInput = DEFAULT_DENYLIST_DOMAINS) {
  if (!rawUrl || typeof rawUrl !== "string" || rawUrl.length > 4096) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    return null;
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const denylistSet = denylistInput instanceof Set ? denylistInput : normalizeDenylist(denylistInput);
  if (isDomainBlocked(host, denylistSet)) {
    return null;
  }

  // Drop credentials & fragment
  parsed.username = "";
  parsed.password = "";
  parsed.hash = "";

  // Normalize trailing slash on non-root paths
  if (parsed.pathname.length > 1 && parsed.pathname.endsWith("/")) {
    parsed.pathname = parsed.pathname.replace(/\/+$/, "");
  }

  // Filter query params to safe allowlist only
  const kept = [];
  for (const [key, val] of parsed.searchParams.entries()) {
    const kLower = key.toLowerCase();
    if (SAFE_QUERY_PARAMS.has(kLower) && val && !looksLikeSecretValue(val)) {
      kept.push([kLower, val]);
    }
  }
  kept.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  const cleanParams = new URLSearchParams();
  for (const [k, v] of kept) {
    cleanParams.append(k, v);
  }
  parsed.search = cleanParams.toString() ? `?${cleanParams.toString()}` : "";

  return {
    url: parsed.toString(),
    domain: host,
  };
}
