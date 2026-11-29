import type { IncomingHttpHeaders } from 'node:http'
import type { Failure, FailureCode } from './types.js'

/**
 * Thrown by the `./protocol` functions on malformed input: a header with no
 * NTLM challenge, bytes that are not a type 2 message, or a server that
 * offered only NTLMv1. The connection's actions never throw it: they turn the
 * same problems into a `PROTOCOL` {@link Failure}. It is exported from both
 * `@b-jones-rfd/ntlm-handshake` and `@b-jones-rfd/ntlm-handshake/protocol`,
 * as one class, so `instanceof NtlmError` works whichever you import.
 */
export class NtlmError extends Error {
  readonly name = 'NtlmError'
  /** HTTP status of the response that carried the problem, when there was one. */
  readonly status: number | undefined

  /**
   * @param message What the server did wrong.
   * @param options `status` of the response, and the underlying `cause`.
   */
  constructor(
    message: string,
    options: { status?: number; cause?: unknown } = {}
  ) {
    super(message, { cause: options.cause })
    this.status = options.status
  }
}

/**
 * A call refused before any I/O: a path on another origin or with user info,
 * or malformed per-call options. Internal: actions convert it into an
 * `INVALID_REQUEST` failure. Its message never carries credentials.
 */
export class InvalidRequestError extends Error {
  readonly name = 'InvalidRequestError'
}

/** A non-2xx response after the handshake. Internal: actions convert it. */
export class HttpStatusError extends Error {
  readonly name = 'HttpStatusError'
  readonly status: number
  readonly body: string
  readonly retryAfterMs: number | undefined

  constructor(status: number, body: string, headers: IncomingHttpHeaders) {
    super(`HTTP ${status}`)
    this.status = status
    this.body = body
    this.retryAfterMs = parseRetryAfter(headers['retry-after'])
  }
}

/** The socket was idle longer than the timeout. Internal. */
export class TimeoutError extends Error {
  readonly name = 'TimeoutError'
  readonly code = 'ETIMEDOUT'
}

/**
 * Parses a `Retry-After` header, either delay-seconds or an HTTP date, into
 * milliseconds (never negative). `undefined` when absent or invalid.
 */
export function parseRetryAfter(
  value: string | string[] | undefined,
  now: number = Date.now()
): number | undefined {
  const raw = Array.isArray(value) ? value[0] : value
  if (raw === undefined) return undefined
  const text = raw.trim()
  if (/^\d+$/.test(text)) return Number(text) * 1000
  const date = Date.parse(text)
  if (Number.isNaN(date)) return undefined
  return Math.max(0, date - now)
}

// Node error codes for a connection that failed before any response: the
// transient network failures retry treats as NETWORK.
const NETWORK_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EPIPE',
])

function classify(error: unknown): FailureCode {
  if (error instanceof NtlmError) return 'PROTOCOL'
  if (error instanceof InvalidRequestError) return 'INVALID_REQUEST'
  if (error instanceof HttpStatusError) {
    return error.status === 401 || error.status === 403 ? 'AUTH' : 'HTTP'
  }
  if (typeof error !== 'object' || error === null) return 'UNKNOWN'
  const { name, code } = error as { name?: unknown; code?: unknown }
  if (name === 'AbortError' || code === 'ABORT_ERR') return 'ABORTED'
  if (name === 'TimeoutError' || code === 'ETIMEDOUT') return 'TIMEOUT'
  if (typeof code === 'string') {
    if (NETWORK_CODES.has(code)) return 'NETWORK'
    // OpenSSL and TLS failures surface as string codes from node:tls.
    if (
      /^(ERR_TLS_|ERR_SSL_|UNABLE_TO_|SELF_SIGNED|CERT_|DEPTH_ZERO)/.test(code)
    )
      return 'NETWORK'
  }
  return 'UNKNOWN'
}

function describe(error: unknown): string {
  if (error instanceof HttpStatusError) {
    return error.body.length > 0
      ? `HTTP ${error.status}: ${error.body}`
      : `HTTP ${error.status}`
  }
  if (error instanceof Error) return error.message
  return String(error)
}

/**
 * Converts anything thrown inside an action into a {@link Failure}, prefixed
 * with the action name and classified by {@link FailureCode}.
 */
export function toFailure(action: string, error: unknown): Failure {
  const failure: Failure = {
    success: false,
    error: `Error in ${action}: ${describe(error)}`,
    code: classify(error),
  }
  if (error instanceof HttpStatusError) {
    failure.status = error.status
    if (error.body.length > 0) failure.details = error.body
    if (error.retryAfterMs !== undefined)
      failure.retryAfterMs = error.retryAfterMs
  } else if (error instanceof NtlmError && error.status !== undefined) {
    failure.status = error.status
  }
  return failure
}
