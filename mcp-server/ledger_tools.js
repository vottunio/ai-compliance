/**
 * AI Ledger tools of the MCP server: record_decision, get_receipt, verify_receipt, check_mandate,
 * get_control_coverage.
 *
 * Where the API key and the activation come from (`ledger` options):
 * - stdio (`index.js`, npx): `stdioLedgerOptions(process.env)`: VOTTUN_LEDGER_API_KEY, VOTTUN_ACTIVATION_ID and
 *   VOTTUN_LEDGER_BASE_URL, read once at start (the process serves one user).
 * - remote (`server.js`, Streamable HTTP, shared by many clients): `remoteLedgerOptions(process.env)`: the key is read
 *   from the headers of EACH request (`X-API-Key`, or `Authorization: Bearer <key>`) and the activation from
 *   `X-Activation-Id`. Nothing is stored between requests or sessions: there is no variable holding a key. The base
 *   URL comes only from the server's environment (a client cannot point the server elsewhere), and `rpc_url` is
 *   refused (the server would fetch a URL chosen by the caller).
 * In both modes a tool argument `activation_id` overrides the configured activation for that call (the Ledger API
 * takes the activation per request and checks it against the key's client).
 *
 * Keys are never logged and never put in a result.
 */
import * as z from "zod/v4";
import { createLedgerHttp, DEFAULT_LEDGER_BASE_URL, LedgerApiError } from "./ledger_api.js";
import { defaultRpcCall, formatReport, parseJsonExact, resultLine, verifyReceipt } from "./ledger_verify.js";

const UUID_ANY = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const HASH_REF = /^[0-9a-f]{64}$/;
const SYSTEM_SLUG = /^[a-z0-9][a-z0-9_-]{0,49}$/;
const EXTERNAL_REF = /^[\x21-\x7e]{1,200}$/;
const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const KEY_ID = /^[0-9a-f]{16}$/;
const PUBLIC_KEYS_TTL_MS = 300000; // the endpoint answers Cache-Control: max-age=300

const trimmed = (v) => (typeof v === "string" && v.trim() !== "" ? v.trim() : undefined);

/** stdio: one user per process; the key and activation come from the environment, read once. */
export function stdioLedgerOptions(env = process.env) {
  const apiKey = trimmed(env.VOTTUN_LEDGER_API_KEY);
  const activationId = trimmed(env.VOTTUN_ACTIVATION_ID);
  return Object.freeze({
    mode: "stdio",
    baseUrl: trimmed(env.VOTTUN_LEDGER_BASE_URL) ?? DEFAULT_LEDGER_BASE_URL,
    allowRpc: true,
    credentials: () => ({ apiKey, activationId }),
    missingKeyText: "Missing VOTTUN_LEDGER_API_KEY. Set it in the MCP server's environment (a Ledger API key, sent as X-API-Key).",
    missingActivationText: "Missing activation: set VOTTUN_ACTIVATION_ID in the MCP server's environment or pass activation_id.",
  });
}

function headerValue(headers, name) {
  const v = headers?.[name];
  return Array.isArray(v) ? v[0] : v;
}

/** The key and activation of ONE request of the remote server (its HTTP headers). */
export function credentialsFromHeaders(headers) {
  let apiKey = trimmed(headerValue(headers, "x-api-key"));
  if (!apiKey) {
    const m = /^Bearer\s+(\S+)\s*$/i.exec(headerValue(headers, "authorization") ?? "");
    if (m) apiKey = m[1];
  }
  return { apiKey, activationId: trimmed(headerValue(headers, "x-activation-id")) };
}

/** remote: many clients share the server; everything comes from the headers of each request. */
export function remoteLedgerOptions(env = process.env) {
  return Object.freeze({
    mode: "remote",
    baseUrl: trimmed(env.VOTTUN_LEDGER_BASE_URL) ?? DEFAULT_LEDGER_BASE_URL,
    allowRpc: false,
    credentials: (extra) => credentialsFromHeaders(extra?.requestInfo?.headers),
    missingKeyText: "Missing Ledger API key. Send it with each MCP request in the X-API-Key header (or Authorization: Bearer <key>).",
    missingActivationText: "Missing activation: send the X-Activation-Id header or pass activation_id.",
  });
}

function textResult(text, structured) {
  return { content: [{ type: "text", text }], structuredContent: structured };
}

function errorResult(code, message, extra = {}) {
  return { content: [{ type: "text", text: message }], structuredContent: { error: code, message, ...extra }, isError: true };
}

const HINTS = {
  check_mandate: {
    404: "This Ledger server does not offer POST /api/v1/ledger/mandates/check yet.",
  },
  get_control_coverage: {
    401: "GET /api/v1/compliance/coverage accepts only a dashboard login (a JWT with the role compliance_officer, admin "
      + "or super_admin), not a Ledger API key, on the current Ledger server.",
  },
};

function apiFailure(error, tool) {
  if (!(error instanceof LedgerApiError)) {
    return errorResult("internal_error", `${tool} failed: ${error?.name || "error"}`);
  }
  const hint = HINTS[tool]?.[error.status];
  const head = error.status ? `Ledger API error ${error.status} (${error.code})` : `Ledger API error (${error.code})`;
  const text = [head + (error.message ? `: ${error.message}` : ""), hint].filter(Boolean).join(" ");
  return errorResult(error.code, text, { status: error.status, ...(hint ? { hint } : {}) });
}

function parseObject(text, what) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new LedgerApiError(200, "invalid_answer", `the Ledger sent ${what} that is not JSON`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new LedgerApiError(200, "invalid_answer", `the Ledger sent ${what} that is not a JSON object`);
  }
  return value;
}

const activationArg = z
  .string()
  .regex(UUID_ANY, "activation_id must be a uuid")
  .optional()
  .describe("Activation (uuid) the call is about. Defaults to VOTTUN_ACTIVATION_ID (local) or the X-Activation-Id header (remote).");

/**
 * Register the five Ledger tools on `server`. `ledger`: stdioLedgerOptions / remoteLedgerOptions, optionally with
 * `fetch` (tests) and `rpcCall` (the JSON-RPC transport of the anchor check).
 */
export function registerLedgerTools(server, ledger, { userAgent } = {}) {
  let http;
  let httpError;
  try {
    http = createLedgerHttp({ baseUrl: ledger.baseUrl, fetchImpl: ledger.fetch, userAgent });
  } catch (error) {
    httpError = error; // reported by each tool; the rest of the server keeps working
  }
  const request = (options) => {
    if (httpError) throw httpError;
    return http(options);
  };

  const missingKey = (tool) => errorResult("missing_api_key", `${ledger.missingKeyText} ${tool} requires it.`);

  function needCredentials(tool, args, extra) {
    const creds = ledger.credentials(extra) ?? {};
    if (!creds.apiKey) return { error: missingKey(tool) };
    const raw = args.activation_id ?? creds.activationId;
    if (!raw) return { error: errorResult("missing_activation_id", ledger.missingActivationText) };
    if (!UUID_ANY.test(raw)) return { error: errorResult("invalid_activation_id", "The activation must be a uuid.") };
    return { apiKey: creds.apiKey, activationId: raw.toLowerCase() };
  }

  let publicKeysCache = null; // public data, not tied to any caller

  async function publishedKeyIds() {
    if (publicKeysCache && publicKeysCache.expires > Date.now()) return publicKeysCache.ids;
    const { text } = await request({ method: "GET", path: "/api/v1/ledger/public-keys" });
    const ids = keyIdsOf(parseObject(text, "a key list"));
    publicKeysCache = { ids, expires: Date.now() + PUBLIC_KEYS_TTL_MS };
    return ids;
  }

  // -- record_decision ---------------------------------------------------------------------------------------------
  server.registerTool(
    "record_decision",
    {
      title: "Record a human decision in the AI Ledger",
      description:
        "Records in the AI Ledger that a person approved, rejected or changed something (identified by its SHA-256, "
        + "subject_ref), decided in another system (ServiceNow, Jira, Teams, Slack or an API). Vottun signs it as a "
        + "decision.reviewed event; decided_by is turned into a pseudonym and never stored. Idempotent by (source, "
        + "external_ref): the same decision again answers duplicate: true, a different one with the same reference is "
        + "refused (409 external_ref_conflict). Needs a Ledger API key with ledger:write. Returns event_id, leaf_index, "
        + "log_ref, source and duplicate.",
      inputSchema: z
        .object({
          system_slug: z.string().regex(SYSTEM_SLUG).describe("The AI system the decision is about (lowercase letters, digits, - and _; 1 to 50)"),
          subject_ref: z.string().regex(HASH_REF).describe("SHA-256 (64 lowercase hex) of what was reviewed"),
          verdict: z.enum(["approved", "rejected", "changed"]),
          decided_by: z.string().min(1).max(320).describe("Who decided in the other system (email or user id); stored only as a pseudonym"),
          source: z.enum(["servicenow", "jira", "teams", "slack", "api"]),
          external_ref: z.string().regex(EXTERNAL_REF).describe("Id of the decision in the other system (1 to 200 printable ASCII characters, no spaces)"),
          changed_artifact_ref: z.string().regex(HASH_REF).optional().describe("SHA-256 of the new artifact: required when verdict is changed, not allowed otherwise"),
          activation_id: activationArg,
        })
        .refine((v) => (v.verdict === "changed") === (v.changed_artifact_ref !== undefined), {
          message: "changed_artifact_ref is required when verdict is changed and not allowed otherwise",
          path: ["changed_artifact_ref"],
        }),
      annotations: {
        title: "Record a human decision in the AI Ledger",
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) => {
      const c = needCredentials("record_decision", args, extra);
      if (c.error) return c.error;
      const body = {
        activation_id: c.activationId,
        system_slug: args.system_slug,
        subject_ref: args.subject_ref,
        verdict: args.verdict,
        decided_by: args.decided_by,
        source: args.source,
        external_ref: args.external_ref,
      };
      if (args.changed_artifact_ref !== undefined) body.changed_artifact_ref = args.changed_artifact_ref;
      try {
        const { text } = await request({ method: "POST", path: "/api/v1/ledger/decisions", body, apiKey: c.apiKey });
        const result = parseObject(text, "an answer");
        return textResult(JSON.stringify(result, null, 2), result);
      } catch (error) {
        return apiFailure(error, "record_decision");
      }
    },
  );

  // -- get_receipt -------------------------------------------------------------------------------------------------
  server.registerTool(
    "get_receipt",
    {
      title: "Get an AI Ledger receipt",
      description:
        "Returns the receipt of one AI Ledger event of the activation (GET /api/v1/ledger/receipts/{event_id}): the "
        + "signed event envelope, its leaf hash and index, the emitter signature, the signed checkpoint, the inclusion "
        + "proof, the anchor (or null) and the links when the event has them. It never carries the payload. Pass it to "
        + "verify_receipt to check it. Needs a Ledger API key (ledger:read or ledger:write). A 409 receipt_not_ready means "
        + "no checkpoint covers the event yet.",
      inputSchema: z.object({
        event_id: z.string().regex(UUID_ANY, "event_id must be a uuid").describe("The event's id (uuid)"),
        activation_id: activationArg,
      }),
      annotations: { title: "Get an AI Ledger receipt", readOnlyHint: true, openWorldHint: true },
    },
    async (args, extra) => {
      const c = needCredentials("get_receipt", args, extra);
      if (c.error) return c.error;
      try {
        const { text } = await request({
          method: "GET",
          path: `/api/v1/ledger/receipts/${encodeURIComponent(args.event_id.toLowerCase())}`,
          query: { activationId: c.activationId },
          apiKey: c.apiKey,
        });
        return textResult(text, parseObject(text, "a receipt"));
      } catch (error) {
        return apiFailure(error, "get_receipt");
      }
    },
  );

  // -- verify_receipt ----------------------------------------------------------------------------------------------
  server.registerTool(
    "verify_receipt",
    {
      title: "Verify an AI Ledger receipt",
      description:
        "Verifies an AI Ledger receipt locally, without trusting Vottun's servers: format, key ids, event hash, "
        + "emitter signature, checkpoint signature, same log, Merkle inclusion, payload commitment, links, passkey "
        + "approval, key trust and anchor (the same steps as the Python verifier `vottun-ledger verify`). Give the "
        + "receipt (the JSON object get_receipt returns, or its JSON text for exact numbers) or an event_id to fetch "
        + "it first (that needs the API key). Key trust compares the receipt's keys with the keys Vottun publishes at "
        + "/api/v1/ledger/public-keys (fetched, or passed as public_keys). Returns ok, each step with pass / fail / "
        + "not_checked / unavailable and a detail, and the names of the steps that checked nothing.",
      inputSchema: z.object({
        receipt: z
          .any()
          .optional()
          .describe("The receipt: a JSON object as get_receipt returns it, or its JSON text (keeps big integers and decimals exact)"),
        event_id: z.string().regex(UUID_ANY, "event_id must be a uuid").optional().describe("Fetch this event's receipt first (needs the API key) instead of passing receipt"),
        activation_id: activationArg,
        public_keys: z
          .object({ keys: z.array(z.object({ key_id: z.string() }).passthrough()) })
          .passthrough()
          .optional()
          .describe("The answer of GET /api/v1/ledger/public-keys, to trust these keys without fetching them"),
        trusted_key_ids: z
          .array(z.string().regex(KEY_ID, "a key id is 16 lowercase hex characters"))
          .optional()
          .describe("More key ids to trust (e.g. your own emitter key, for a log in client mode)"),
        skip_key_trust: z.boolean().optional().describe("Do not compare the keys with any trusted set (key_trust is then not_checked)"),
        rpc_url: z.string().url().optional().describe("Local server only: an RPC of the anchor's network, to check the anchor on chain"),
        anchor_contract: z.string().regex(/^0x[0-9a-fA-F]{40}$/).optional().describe("With rpc_url: the LedgerAnchor contract that must have anchored it"),
      }),
      annotations: { title: "Verify an AI Ledger receipt", readOnlyHint: true, openWorldHint: true },
    },
    async (args, extra) => {
      const given = args.receipt !== undefined;
      if (given === (args.event_id !== undefined)) {
        return errorResult("invalid_arguments", "Pass exactly one of receipt or event_id.");
      }
      if (args.rpc_url !== undefined && !ledger.allowRpc) {
        return errorResult("rpc_not_allowed", "rpc_url is only available in the local (stdio) server: the shared server does not fetch URLs chosen by its callers.");
      }
      if (args.anchor_contract !== undefined && args.rpc_url === undefined) {
        return errorResult("invalid_arguments", "anchor_contract needs rpc_url.");
      }
      if (args.public_keys !== undefined && args.skip_key_trust) {
        return errorResult("invalid_arguments", "public_keys and skip_key_trust exclude each other.");
      }
      let receipt;
      try {
        if (given) {
          receipt = typeof args.receipt === "string" ? parseJsonExact(args.receipt, { duplicateKeys: "error", skipBom: true }) : args.receipt;
        } else {
          const c = needCredentials("verify_receipt", args, extra);
          if (c.error) return c.error;
          const { text } = await request({
            method: "GET",
            path: `/api/v1/ledger/receipts/${encodeURIComponent(args.event_id.toLowerCase())}`,
            query: { activationId: c.activationId },
            apiKey: c.apiKey,
          });
          receipt = parseJsonExact(text, { duplicateKeys: "error" });
        }
      } catch (error) {
        if (error instanceof LedgerApiError) return apiFailure(error, "verify_receipt");
        return errorResult("unreadable_receipt", `The receipt cannot be read: ${error.message}`);
      }

      let trustedKeys = null;
      let trust;
      if (args.skip_key_trust) {
        trust = { source: "none", key_ids: [] };
      } else {
        let published;
        try {
          published = args.public_keys !== undefined ? keyIdsOf(args.public_keys) : await publishedKeyIds();
        } catch (error) {
          const text = error instanceof LedgerApiError ? `${error.code}${error.message ? `: ${error.message}` : ""}` : String(error?.message || error);
          return errorResult(
            "public_keys_unavailable",
            `The published Ledger keys could not be read (${text}). Pass public_keys, or skip_key_trust: true to verify without key trust.`,
          );
        }
        const ids = [...new Set([...published, ...(args.trusted_key_ids ?? [])])];
        trustedKeys = ids;
        trust = { source: args.public_keys !== undefined ? "given" : "published", key_ids: ids };
      }

      const report = await verifyReceipt(receipt, {
        trustedKeys,
        rpcUrl: args.rpc_url ?? null,
        anchorContract: args.anchor_contract ?? null,
        rpcCall: ledger.rpcCall ?? ((url, method, params) => defaultRpcCall(url, method, params, { fetchImpl: ledger.fetch ?? globalThis.fetch })),
      });
      const result = {
        ok: report.ok,
        result: resultLine(report),
        not_checked: report.not_checked,
        links: report.links,
        anchor: report.anchor,
        approval: report.approval,
        steps: report.steps,
        trusted_keys: trust,
        receipt_source: given ? "given" : "fetched",
        ...(given ? {} : { event_id: args.event_id.toLowerCase() }),
      };
      const trustLine = trust.source === "none"
        ? "trusted keys: none (skip_key_trust)"
        : `trusted keys (${trust.source === "given" ? "given public_keys" : "published by Vottun"}${args.trusted_key_ids?.length ? " + trusted_key_ids" : ""}): ${trust.key_ids.join(", ") || "none"}`;
      return textResult(`${formatReport(report)}\n${trustLine}`, result);
    },
  );

  // -- check_mandate -----------------------------------------------------------------------------------------------
  server.registerTool(
    "check_mandate",
    {
      title: "Check an action against its mandate",
      description:
        "Asks the AI Ledger whether an action is inside the current mandate of an AI system (POST "
        + "/api/v1/ledger/mandates/check). Read only: nothing is recorded. scope.actions limits the action; "
        + "limits max_X / min_X (numbers) and allow_X (booleans) are compared with values.X. Returns has_mandate, "
        + "within_mandate (a mandate and no breaches), the mandate (mandate_ref, version, scope, limits, approver, "
        + "justification, event_id) or null, breaches ({rule, limit, value}) and unchecked (what could not be judged). "
        + "Needs a Ledger API key (ledger:read or ledger:write).",
      inputSchema: z.object({
        system_slug: z.string().regex(SYSTEM_SLUG).describe("The AI system whose mandate applies"),
        action: z.string().max(200).optional().describe("The action to judge, compared with the mandate's scope.actions"),
        values: z
          .record(z.string(), z.unknown())
          .optional()
          .describe('Values of the action, compared with the limits (e.g. {"amount_eur": 1200} for limits.max_amount_eur)'),
        activation_id: activationArg,
      }),
      annotations: { title: "Check an action against its mandate", readOnlyHint: true, openWorldHint: true },
    },
    async (args, extra) => {
      const c = needCredentials("check_mandate", args, extra);
      if (c.error) return c.error;
      const body = { activation_id: c.activationId, system_slug: args.system_slug, values: args.values ?? {} };
      if (args.action !== undefined) body.action = args.action;
      try {
        const { text } = await request({ method: "POST", path: "/api/v1/ledger/mandates/check", body, apiKey: c.apiKey });
        const result = parseObject(text, "an answer");
        return textResult(JSON.stringify(result, null, 2), result);
      } catch (error) {
        return apiFailure(error, "check_mandate");
      }
    },
  );

  // -- get_control_coverage ----------------------------------------------------------------------------------------
  server.registerTool(
    "get_control_coverage",
    {
      title: "Get compliance control coverage",
      description:
        "Per control of a framework (ISO/IEC 42001, EU AI Act or NIST AI RMF), whether the AI Ledger holds evidence "
        + "for it in a period (GET /api/v1/compliance/coverage): status evidenced, partial, missing or not_mapped, "
        + "event_count, the event types mapped to it and open_gaps. Also returns the period, an applicability note and "
        + "has_log. The period defaults to the last 30 days (UTC, inclusive) and can be at most 366 days.",
      inputSchema: z.object({
        framework: z.enum(["iso_42001", "ai_act", "nist_ai_rmf"]).optional().describe("Default iso_42001"),
        date_from: z.string().regex(DATE).optional().describe("First day, YYYY-MM-DD (default: 29 days before date_to)"),
        date_to: z.string().regex(DATE).optional().describe("Last day, YYYY-MM-DD (default: today, UTC)"),
        activation_id: activationArg,
      }),
      annotations: { title: "Get compliance control coverage", readOnlyHint: true, openWorldHint: true },
    },
    async (args, extra) => {
      const c = needCredentials("get_control_coverage", args, extra);
      if (c.error) return c.error;
      try {
        const { text } = await request({
          method: "GET",
          path: "/api/v1/compliance/coverage",
          query: { activationId: c.activationId, framework: args.framework, date_from: args.date_from, date_to: args.date_to },
          apiKey: c.apiKey,
        });
        const result = parseObject(text, "an answer");
        return textResult(JSON.stringify(result, null, 2), result);
      } catch (error) {
        return apiFailure(error, "get_control_coverage");
      }
    },
  );
}

/** The key ids of a /api/v1/ledger/public-keys answer (every published key: in use and retired, as LEDGER_KEYS.md says). */
export function keyIdsOf(answer) {
  const keys = answer !== null && typeof answer === "object" ? answer.keys : undefined;
  if (!Array.isArray(keys)) throw new LedgerApiError(200, "invalid_answer", "the key list has no keys array");
  const ids = keys.map((k) => (k !== null && typeof k === "object" ? k.key_id : undefined));
  if (!ids.every((id) => typeof id === "string" && KEY_ID.test(id))) {
    throw new LedgerApiError(200, "invalid_answer", "the key list holds a key_id that is not 16 lowercase hex characters");
  }
  return ids;
}
