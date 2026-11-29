import type { IncomingHttpHeaders } from 'node:http'
import type { AgentOptions } from 'node:https'
import type { Readable } from 'node:stream'

/**
 * Public types for `@b-jones-rfd/ntlm-handshake`.
 *
 * Every action resolves to a {@link Result} and never throws: check
 * `result.success` to narrow to {@link Success} or {@link Failure}.
 *
 * @module
 */

/** Successful action result. The payload is in `data`. */
export type Success<T> = { success: true; data: T }

/**
 * Classification of a {@link Failure}. Branch on this rather than on the
 * `error` text.
 *
 * - `HTTP`: the server answered with a non-2xx status other than 401/403. See `status` and `details`.
 * - `AUTH`: 401 or 403 after the handshake: the server rejected the credentials or the account lacks access.
 * - `PROTOCOL`: the server can't do NTLMv2. It offered no NTLM, sent a malformed challenge, offered only NTLMv1, or didn't ask for NTLM on a request that has a body.
 * - `INVALID_REQUEST`: the call was refused before anything was sent: its `path` is on another origin or carries user info, or a per-call option is malformed.
 * - `TIMEOUT`: the socket was idle longer than `timeout`.
 * - `ABORTED`: the request was cancelled through `signal`.
 * - `NETWORK`: DNS, connection or TLS failure before a response arrived.
 * - `PARSE`: the server answered 2xx but the body was not in the expected shape.
 * - `UNKNOWN`: anything else.
 */
export type FailureCode =
  | 'HTTP'
  | 'AUTH'
  | 'PROTOCOL'
  | 'INVALID_REQUEST'
  | 'TIMEOUT'
  | 'ABORTED'
  | 'NETWORK'
  | 'PARSE'
  | 'UNKNOWN'

/**
 * Failed action result.
 *
 * `error` is a human-readable message prefixed with the action name, for
 * logging. It never contains credentials. `code` classifies the failure.
 */
export type Failure = {
  success: false
  /** `Error in <action>: …`, for logging. */
  error: string
  /** What went wrong. Branch on this, not on `error`. */
  code: FailureCode
  /** HTTP status of the response, for `HTTP` and `AUTH` failures, and `PROTOCOL` failures that came with one. */
  status?: number
  /** The response body as text, when a non-2xx response carried one. */
  details?: unknown
  /** How long the server asked clients to wait, from a `Retry-After` header. The retry logic honours it. */
  retryAfterMs?: number
}

/**
 * Discriminated union returned by every action.
 *
 * @example
 * const res = await connection.testConnection()
 * if (res.success) console.log('Authenticated')
 * else console.error(res.code, res.error)
 */
export type Result<T> = Success<T> | Failure

/**
 * Opt-in retry for read actions. Writes are never retried automatically.
 * Delays use exponential backoff with full jitter:
 * `random(0, min(maxDelayMs, baseDelayMs * 2^(attempt - 1)))`. When the server
 * sent `Retry-After`, that wait is used instead; if it exceeds `maxDelayMs`,
 * retrying stops and the failure is returned with `retryAfterMs` set.
 */
export type RetryOptions = {
  /** Extra attempts after the first failure. @defaultValue `2` */
  retries?: number
  /** Base delay in milliseconds. @defaultValue `200` */
  baseDelayMs?: number
  /** Upper bound on a single delay, including a server-requested `Retry-After`. @defaultValue `5000` */
  maxDelayMs?: number
  /**
   * Decides whether a failed attempt is retried. `attempt` is 1-based. The
   * default is {@link isTransientFailure}. `ABORTED` is never retried.
   */
  retryOn?: (failure: Failure, attempt: number) => boolean
}

/** The Windows account an NTLM handshake authenticates as. */
export type NtlmCredentials = {
  /**
   * Account name. `DOMAIN\user` and `user@domain` are split into user and
   * domain; an explicit `domain` wins over either.
   */
  username: string
  /** Password for `username`. Read it from the environment rather than hard-coding it. */
  password: string
  /**
   * NTLM (NetBIOS) domain of the account, e.g. `'CONTOSO'`. Leave it out for
   * an account local to the server.
   * @defaultValue the domain in `username`, else `''`
   */
  domain?: string
  /**
   * Workstation name sent in the handshake. Empty sends none, so the client's
   * host name is not disclosed.
   * @defaultValue `''`
   */
  workstation?: string
}

/** Where to connect and how to authenticate. */
export type NtlmConnectionOptions = NtlmCredentials & {
  /**
   * The `http:` or `https:` URL the connection is bound to. Credentials are
   * only ever sent to this URL's origin.
   */
  url: string
  /**
   * Socket inactivity timeout for each leg of the handshake, in
   * milliseconds. A call fails with `TIMEOUT` if no bytes arrive for this
   * long. Use `signal` with `AbortSignal.timeout()` to cap the total time.
   * @defaultValue `30000`
   */
  timeout?: number
  /**
   * Options for the per-call `https.Agent` (or `http.Agent`), such as `ca`
   * for an internal certificate authority. `keepAlive` and `maxSockets` are
   * fixed by the handshake and cannot be overridden.
   * @example
   * agentOptions: { ca: fs.readFileSync('corp-root-ca.pem') }
   */
  agentOptions?: AgentOptions
  /**
   * Retries transient failures on reads. Off unless set; `{}` turns on the
   * defaults.
   * @example
   * retry: { retries: 3, baseDelayMs: 500 }
   */
  retry?: RetryOptions
}

/** Options for {@link NtlmConnection.testConnection}. */
export type TestConnectionOptions = {
  /** Overrides the connection's `timeout` for this call. */
  timeout?: number
  /**
   * Cancels the call, which then fails with `ABORTED`.
   * @example
   * connection.testConnection({ signal: AbortSignal.timeout(5000) })
   */
  signal?: AbortSignal
}

/** Options for {@link NtlmConnection.request}. */
export type RequestOptions = {
  /**
   * Where to send the request, resolved against the connection's `url` by
   * URL rules: `_api/web` resolves under `url`'s path, `/_api/web` replaces
   * it, and an absolute URL is used as is. The result must be on `url`'s
   * origin, or the call fails with `INVALID_REQUEST` before anything is sent.
   * @example
   * // url: 'https://sharepoint.contoso.local/sites/finance/'
   * path: '_api/web/lists' // https://sharepoint.contoso.local/sites/finance/_api/web/lists
   */
  path: string
  /** HTTP method. @defaultValue `'GET'` */
  method?: string
  /**
   * Request headers. `Authorization`, `Connection` and `Host` belong to the
   * handshake and the connection's origin, so they are dropped.
   */
  headers?: Record<string, string | number>
  /**
   * Request body, sent only with the authenticated leg. A string or
   * `Uint8Array` goes out with a `Content-Length`. A `Readable` goes out
   * chunked unless you set `Content-Length`, can be sent only once, and is
   * never retried. If the call fails before the body is sent, the stream is
   * left unread: destroy it yourself (for a file stream, that closes the file).
   */
  body?: string | Uint8Array | Readable
  /**
   * How a 2xx body is returned: decoded UTF-8 text, the bytes, or a
   * `Readable` that releases the socket when it closes. A non-2xx body is
   * always read as text, into the failure's `details`.
   * @defaultValue `'text'`
   */
  responseType?: 'text' | 'buffer' | 'stream'
  /**
   * Opens the handshake with a `GET` of this path instead of the request
   * itself, resolved as `path` is. Use it when the request's own URL can't
   * take a body-less probe. If the probe isn't challenged, the request is
   * sent without authentication.
   */
  probePath?: string
  /** Overrides the connection's `timeout` for this call. */
  timeout?: number
  /** Cancels the call, which then fails with `ABORTED`. */
  signal?: AbortSignal
}

/** A server's answer to {@link NtlmConnection.request}. */
export type NtlmResponse<T> = {
  /** HTTP status, always 2xx: other statuses are a {@link Failure}. */
  status: number
  /** Response headers, names lower-cased. */
  headers: IncomingHttpHeaders
  /** The body, as `responseType` asked for. */
  body: T
}

/**
 * The `request` action. Its result's `body` type follows `responseType`:
 * `string` for `'text'` (the default), `Uint8Array` for `'buffer'` (a
 * `Buffer` at runtime), and `Readable` for `'stream'`.
 */
export type RequestAction = {
  (
    options: RequestOptions & { responseType?: 'text' }
  ): Promise<Result<NtlmResponse<string>>>
  (
    options: RequestOptions & { responseType: 'buffer' }
  ): Promise<Result<NtlmResponse<Uint8Array>>>
  (
    options: RequestOptions & { responseType: 'stream' }
  ): Promise<Result<NtlmResponse<Readable>>>
  /** When `responseType` is only known as the union. */
  (
    options: RequestOptions
  ): Promise<Result<NtlmResponse<string | Uint8Array | Readable>>>
}

/** The `testConnection` action. */
export type TestConnectionAction = (
  options?: TestConnectionOptions
) => Promise<Result<void>>

/**
 * State shared between actions on one connection. Each call does its own
 * handshake, so today it holds nothing. Pass one context to several
 * standalone factories so they share whatever later releases keep here.
 */
export interface ConnectionContext {}

/**
 * Creates an action bound to one connection. Call it once with your
 * {@link NtlmConnectionOptions}, then call the action as often as needed.
 *
 * @param options The connection's URL and account. Validated at once.
 * @param context State to share with other actions; one is created if omitted.
 * @returns The action.
 * @throws {TypeError} When `options` are malformed.
 */
export type ActionFactory<TAction> = (
  options: NtlmConnectionOptions,
  context?: ConnectionContext
) => TAction

/** Every action, bound to one NTLM host. Create it with `createNtlmConnection`. */
export type NtlmConnection = {
  /**
   * Sends one NTLM-authenticated request to a path on the connection's
   * origin, running the whole handshake on one socket.
   *
   * - **Where:** `path` resolves against `url` by URL rules. A result on any
   *   other origin, or with user info, is refused before anything is sent.
   * - **The handshake:** the first leg sends the request's method and URL
   *   without a body, or a `GET` of `probePath` when one is given. The body
   *   goes only with the authenticated leg.
   * - **When the server doesn't ask for NTLM:** a request without a body
   *   takes that first response as its answer. A request with a body fails
   *   with `PROTOCOL` and its body is never sent. After an unchallenged
   *   `probePath`, the request is sent without authentication.
   * - **The body:** `responseType` picks text (the default), bytes or a
   *   `Readable`. A streamed body holds the socket until the stream closes, so
   *   read it to the end or destroy it. The connection's `timeout` and the
   *   call's `signal` still apply while it is read: a stall longer than
   *   `timeout`, or an abort, destroys the stream with an error, so attach an
   *   `'error'` listener (`pipeline` does). When the server answered without
   *   asking for NTLM, the body was already read in full and the stream
   *   replays it from memory.
   * - **Retry:** with the connection's `retry` set, `GET` and `HEAD` are
   *   retried on transient failures. Other methods, and a call with a
   *   `Readable` body, are sent once.
   *
   * @param options The request: `path` (required), `method`, `headers`,
   *   `body`, `responseType`, `probePath`, `timeout` and `signal`.
   * @returns `data` is an {@link NtlmResponse} whose `body` follows
   *   `responseType`. A non-2xx answer is a failure: `AUTH` for 401 and 403,
   *   `HTTP` otherwise, with the body as text in `details`. `PROTOCOL` means
   *   the server can't do NTLMv2; `INVALID_REQUEST` means the call was refused
   *   before anything was sent.
   * @example
   * const res = await connection.request({ path: '_api/web/lists', headers: { Accept: 'application/json' } })
   * if (res.success) console.log(JSON.parse(res.data.body))
   * @example
   * const file = await connection.request({ path: 'Shared Documents/report.pdf', responseType: 'stream' })
   * if (file.success) await pipeline(file.data.body, createWriteStream('report.pdf'))
   */
  request: RequestAction
  /**
   * Proves the credentials work: one authenticated `GET` of the
   * connection's `url`, completing the NTLM handshake.
   *
   * A server that doesn't ask for NTLM and answers 2xx also succeeds, since
   * nothing was refused.
   *
   * @param options An optional per-call `timeout` and `signal`.
   * @returns `data` is `undefined`. A wrong password is an `AUTH` failure; a
   *   server that can't do NTLMv2 is a `PROTOCOL` failure.
   */
  testConnection: TestConnectionAction
}
