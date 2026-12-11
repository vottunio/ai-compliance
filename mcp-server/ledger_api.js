/**
 * HTTP access to the AI Ledger API (https://app.aiact50.com by default), as the Python and TypeScript SDKs call it:
 * the API key in `X-API-Key`, JSON bodies, `activationId` in the query of reads, redirects refused (a redirect would
 * carry the API key to whatever host it names), https only (plain http only for localhost / 127.0.0.1).
 *
 * The API key is a parameter of each request: nothing here keeps it. Error texts never carry it, nor the request URL.
 * Refusals come as FastAPI `{"detail": ...}` bodies: `{"code", "message"}` (Ledger routes), `{"error_code", "message"}`
 * (shared auth), a list (422 validation, never echoing the input) or a string.
 */
export const DEFAULT_LEDGER_BASE_URL = "https://app.aiact50.com";
export const LEDGER_TIMEOUT_MS = 30000;

const BASE_URL_RULE = "VOTTUN_LEDGER_BASE_URL must be an https URL (plain http only for localhost or 127.0.0.1)";

/** A refusal or a transport failure of the Ledger API. `status` 0 means the Ledger could not be reached. */
export class LedgerApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = "LedgerApiError";
    this.status = status;
    this.code = code;
  }
}

/** The base URL without trailing slashes, if it is https (or http to localhost / 127.0.0.1). Never echoes the value. */
export function checkBaseUrl(baseUrl) {
  let url;
  try {
    url = new URL(String(baseUrl));
  } catch {
    throw new LedgerApiError(0, "invalid_base_url", BASE_URL_RULE);
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol === "https:" || (url.protocol === "http:" && local)) return String(baseUrl).replace(/\/+$/, "");
  throw new LedgerApiError(0, "invalid_base_url", BASE_URL_RULE);
}

/** The class name and error code of a transport failure (never the URL or a message that could hold it). */
export function describeError(error) {
  if (error instanceof Error) {
    const code = typeof error.code === "string" ? error.code : undefined;
    const causeCode = error.cause && typeof error.cause === "object" && typeof error.cause.code === "string" ? error.cause.code : undefined;
    const tag = [code, causeCode].filter(Boolean).join(", ");
    return tag ? `${error.name} (${tag})` : error.name;
  }
  return typeof error;
}

/** {code, message} of a refusal body. */
export function problem(status, statusText, text) {
  const fallback = `http_${status}`;
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return { code: fallback, message: statusText || "" };
  }
  const detail = body !== null && typeof body === "object" ? body.detail : undefined;
  if (detail !== null && typeof detail === "object" && !Array.isArray(detail)) {
    return {
      code: String(detail.code || detail.error_code || fallback),
      message: detail.message ? String(detail.message) : "",
    };
  }
  if (Array.isArray(detail)) {
    const parts = detail.slice(0, 5).filter((e) => e !== null && typeof e === "object")
      .map((e) => `${Array.isArray(e.loc) ? e.loc.map(String).join(".") : ""}: ${String(e.msg)}`);
    return { code: "validation_error", message: parts.join("; ") };
  }
  if (detail === undefined || detail === null) return { code: fallback, message: statusText || "" };
  return { code: fallback, message: String(detail) };
}

/**
 * A request function bound to a base URL. `request({method, path, query, body, apiKey})` resolves to
 * `{status, text}` for a 2xx answer and throws LedgerApiError otherwise.
 */
export function createLedgerHttp({ baseUrl = DEFAULT_LEDGER_BASE_URL, fetchImpl, timeoutMs = LEDGER_TIMEOUT_MS, userAgent = "vottun-ai-compliance-mcp" } = {}) {
  const base = checkBaseUrl(baseUrl);
  return async function request({ method, path, query, body, apiKey }) {
    const doFetch = fetchImpl ?? globalThis.fetch;
    if (typeof doFetch !== "function") throw new LedgerApiError(0, "no_fetch", "no fetch available: use Node 18 or later");
    const entries = Object.entries(query ?? {}).filter(([, v]) => v !== undefined && v !== null);
    const qs = entries.length ? "?" + new URLSearchParams(entries.map(([k, v]) => [k, String(v)])).toString() : "";
    const headers = { Accept: "application/json", "User-Agent": userAgent };
    if (apiKey) headers["X-API-Key"] = apiKey;
    let payload;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();
    let response;
    let text;
    try {
      response = await doFetch(base + path + qs, { method, headers, body: payload, signal: controller.signal, redirect: "error" });
      text = await response.text();
    } catch (error) {
      const why = controller.signal.aborted ? `no answer within ${Math.round(timeoutMs / 1000)} s` : describeError(error);
      throw new LedgerApiError(0, "ledger_unreachable", `could not reach the Ledger (${why})`);
    } finally {
      clearTimeout(timer);
    }
    if (response.status < 200 || response.status >= 300) {
      const { code, message } = problem(response.status, response.statusText, text);
      throw new LedgerApiError(response.status, code, message);
    }
    return { status: response.status, text };
  };
}
