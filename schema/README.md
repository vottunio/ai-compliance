# AI usage event schema (v1)

`ai-usage-event.v1.json` is the JSON Schema (draft 2020-12, declared in its `$schema`) of the payload of AI-usage events recorded by the Vottun AI Ledger. Its `$id` is `https://raw.githubusercontent.com/vottunio/ai-compliance/main/schema/ai-usage-event.v1.json`, and the events it describes carry `schema_id` `vottun.ai_usage/1`.

The payload sits inside the Ledger's v1 receipt envelope, under the HMAC commitment: what this schema describes is what the signed receipt commits to. The schema is generated from the model that the Vottun backend validates every event against, and a test in the backend fails if the two ever differ.

## No content, only fingerprints

An event never contains message text, conversation titles or file names. Every object in the schema sets `additionalProperties: false`, so such fields cannot be added at any level. What an event carries instead is:

- SHA-256 hashes of the content (`content.sha256`, `files[].sha256`, optionally `files[].md5` when the provider only gives MD5),
- counts and sizes (`content.chars`, `files[].size_bytes`),
- data classes (`personal`, `financial`, `customer`), decided locally when the event is received,
- opaque identifiers and pseudonyms.

## Top-level fields

| Field | Meaning |
| --- | --- |
| `schema_id` | Always `vottun.ai_usage/1`. |
| `source` | The connector the event came from: `chatgpt_enterprise` (ChatGPT Enterprise), `claude_enterprise` (Claude Enterprise), `microsoft_copilot` (Microsoft 365 Copilot) or `google_gemini` (Gemini in Google Workspace, metadata only: no content fingerprint). |
| `source_event_id` | The event's id in the provider's own system. |
| `occurred_at` | When the event happened, as a timezone-aware date-time. |
| `actor_ref` | Pseudonym of the user, `usr_` followed by 16 lowercase hex characters, or `null` when an API key acted. No email or name. |
| `tool` | What was used: `vendor`, `product`, and optionally `model`, `surface`, `container_id` and `container_name` (a custom GPT or project). |
| `action` | `message`, `file`, `session`, or `admin:<provider action name>`. |
| `outcome` | Result of the action as reported by the provider, if any. |
| `role` | `user` or `assistant`, for message events. |
| `conversation_ref` | Opaque provider conversation id, if any. |
| `content` | Fingerprint of the message: `sha256`, `chars`, `data_classes`. |
| `files` | List of file fingerprints: `sha256`, `md5`, `size_bytes`, `mime_type`, `data_classes`. |
| `trace` | Optional cross-agent trace: `trace_id` (W3C Trace Context, 32 lowercase hex characters, not all zeros) and `parent_ref`. |

Value patterns that the backend enforces beyond the type (hex lengths of hashes, `actor_ref` format, non-negative sizes, timezone-aware timestamps) are validation rules in the backend, not constraints expressed in this schema file. A payload that passes this schema can still be rejected by the backend.

## Relation to the IETF draft

The event model is aligned with `draft-sharif-agent-audit-trail-09`. The Ledger can export events to that format. Fields for which patents have been declared are not emitted.

## Verifying a receipt

Receipts are signed with Ed25519 and checked offline:

1. Get the public keys from [`LEDGER_KEYS.md`](../LEDGER_KEYS.md) in this repository. They are also served at `https://app.aiact50.com/api/v1/ledger/public-keys`; if the two disagree, do not trust either.
2. Run the verifier from [`sdk-python/`](../sdk-python), which installs the `vottun-ledger` command. `LEDGER_KEYS.md` has the install and usage steps.

The verifier is not published on PyPI; install it from this repository as described there.
