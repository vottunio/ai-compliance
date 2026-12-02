/**
 * Errors of the AI Ledger capture SDK. None of them ever carries the API key or a payload.
 *
 * The Python SDK raises `ValueError` for usage errors; here they are `LedgerUsageError`, so that callers can tell a
 * mistake in their own call (fix the call) from `LedgerUnavailable` (on_failure "block": the Ledger cannot take the
 * event now or refused it for good).
 */

/** Something the Ledger or the local setup refused. */
export class LedgerError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** A usage error: an unknown event type, decimals in the payload, a non-pseudonymous actor, links that break the
 * contract, a closed session... Thrown whatever `onFailure` says (the Python SDK's ValueError). */
export class LedgerUsageError extends LedgerError {}

/** onFailure "block": the event cannot be recorded (local store) or the server refused for good. */
export class LedgerUnavailable extends LedgerError {}

/** A usage error: the store was never initialised (`initStore`), or its emitter key file is missing when an event
 * has to be signed. */
export class LedgerNotInitialized extends LedgerUsageError {}

/** The event is not in the local store, or the Ledger does not hold it. */
export class ReceiptNotFound extends LedgerError {}

/** The event is not uploaded yet, or no checkpoint covers it yet: ask again later. */
export class ReceiptNotReady extends LedgerError {}

/** The session already has its session.closed event (a usage error). */
export class SessionClosed extends LedgerUsageError {}

/** The class name and a short reason of an unexpected error, for logs and messages (never a payload). */
export function describeError(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code;
    const cause = (error as { cause?: { code?: unknown } }).cause;
    const causeCode = cause && typeof cause === "object" && typeof cause.code === "string" ? cause.code : undefined;
    const tag = [typeof code === "string" ? code : undefined, causeCode].filter(Boolean).join(", ");
    return tag ? `${error.name} (${tag})` : error.name;
  }
  return typeof error;
}
