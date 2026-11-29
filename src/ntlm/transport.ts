/**
 * NTLM-authenticated HTTP on node:http and node:https.
 *
 * NTLM authenticates the TCP connection, not the request, so the handshake
 * (type 1 → 401 with type 2 → type 3 with the real request) must travel over
 * one keep-alive socket. Each call gets its own agent limited to one socket,
 * destroyed when the call completes or, for a streamed response, when the
 * stream closes.
 */
import http from 'node:http'
import https from 'node:https'
import type {
  IncomingHttpHeaders,
  IncomingMessage,
  OutgoingHttpHeaders,
} from 'node:http'
import { Readable } from 'node:stream'
import { NtlmError, TimeoutError } from '../errors.js'
import type { NtlmCredentials } from '../types.js'
import {
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
} from './messages.js'

/** One call through the transport. Internal. */
export type TransportRequest = {
  url: URL
  method: string
  credentials: NtlmCredentials
  /** Socket inactivity timeout for each leg, in milliseconds. */
  timeout: number
  headers?: Record<string, string | number>
  /** Sent only with the type 3 leg. A `Readable` goes out chunked unless a `Content-Length` header is given, and can be sent only once. */
  body?: string | Uint8Array | Readable
  /** Hand a 2xx body over as a stream instead of buffering it. */
  stream?: boolean
  /** Opens the handshake with a `GET` of this URL (same origin as `url`) instead of the real request. */
  probeUrl?: URL
  signal?: AbortSignal
  agentOptions?: https.AgentOptions
}

/** What the server finally answered. `stream` is set instead of `body` for a streamed 2xx. */
export type TransportResponse = {
  status: number
  headers: IncomingHttpHeaders
  body: Buffer
  stream?: IncomingMessage
}

/**
 * Headers the transport manages; a caller's copies are dropped. `Host` always
 * names the connection's origin, so a proxy that routes by it can't send the
 * authenticated leg elsewhere.
 */
const RESERVED_HEADERS = new Set(['authorization', 'connection', 'host'])

/** Headers that describe a body, left off the body-less first leg. */
const BODY_HEADERS = new Set([
  'content-type',
  'content-length',
  'content-encoding',
  'transfer-encoding',
])

function callerHeaders(
  headers: Record<string, string | number> = {},
  { withBody = true } = {}
): OutgoingHttpHeaders {
  const out: OutgoingHttpHeaders = {}
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase()
    if (RESERVED_HEADERS.has(name)) continue
    if (!withBody && BODY_HEADERS.has(name)) continue
    out[key] = value
  }
  return out
}

function hasHeader(headers: OutgoingHttpHeaders, name: string): boolean {
  const lower = name.toLowerCase()
  return Object.keys(headers).some((key) => key.toLowerCase() === lower)
}

type Leg = {
  url: URL
  method: string
  headers: OutgoingHttpHeaders
  body?: string | Uint8Array | Readable
  stream?: boolean
}

function send(
  agent: http.Agent,
  leg: Leg,
  timeout: number,
  signal: AbortSignal | undefined
): Promise<TransportResponse> {
  const client = leg.url.protocol === 'http:' ? http : https
  return new Promise((resolve, reject) => {
    const { body } = leg
    const payload =
      body === undefined || body instanceof Readable
        ? body
        : typeof body === 'string'
          ? Buffer.from(body, 'utf8')
          : body
    const headers = { ...leg.headers }
    // A known length always, unless the body is a stream: some servers (an
    // on-premises SharePoint farm) refuse a chunked request body.
    if (!(payload instanceof Readable) && !hasHeader(headers, 'content-length'))
      headers['Content-Length'] = payload ? payload.length : 0
    // Node chunks a body by default only for some methods (not GET, HEAD or
    // DELETE); without a length or this header, the server would read the
    // body as the next request.
    if (
      payload instanceof Readable &&
      !hasHeader(headers, 'content-length') &&
      !hasHeader(headers, 'transfer-encoding')
    )
      headers['Transfer-Encoding'] = 'chunked'

    const req = client.request(
      leg.url,
      { method: leg.method, headers, agent, signal },
      (res) => {
        const status = res.statusCode ?? 0
        if (leg.stream && status >= 200 && status <= 299) {
          resolve({
            status,
            headers: res.headers,
            body: Buffer.alloc(0),
            stream: res,
          })
          return
        }
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('error', reject)
        res.on('end', () =>
          resolve({ status, headers: res.headers, body: Buffer.concat(chunks) })
        )
      }
    )
    req.setTimeout(timeout, () => {
      req.destroy(new TimeoutError(`No response within ${timeout} ms`))
    })
    req.on('error', reject)
    if (payload instanceof Readable) {
      payload.once('error', (error) => req.destroy(error))
      payload.pipe(req)
    } else {
      req.end(payload)
    }
  })
}

function createAgent(request: TransportRequest): http.Agent {
  // keepAlive and maxSockets come last so agentOptions can't break the handshake.
  const options = { ...request.agentOptions, keepAlive: true, maxSockets: 1 }
  return request.url.protocol === 'http:'
    ? new http.Agent(options)
    : new https.Agent(options)
}

/**
 * Runs the NTLM handshake and the real request on one socket.
 *
 * Leg 1 sends the real method and URL without a body, or a `GET` of
 * `probeUrl`. When it isn't answered with a 401:
 * - after a probe, the real request is sent without authentication;
 * - a request without a body takes that response as its answer;
 * - a request with a body throws, so the body is never silently dropped.
 *
 * @throws {NtlmError} When the server can't do NTLMv2, or didn't challenge a
 *   request that has a body.
 * @throws Node's network, timeout and abort errors.
 */
export async function ntlmRequest(
  request: TransportRequest
): Promise<TransportResponse> {
  const agent = createAgent(request)
  const { timeout, signal } = request
  const realLeg = (authorization?: string): Leg => ({
    url: request.url,
    method: request.method,
    headers: {
      ...callerHeaders(request.headers),
      Connection: 'keep-alive',
      ...(authorization === undefined ? {} : { Authorization: authorization }),
    },
    body: request.body,
    stream: request.stream,
  })

  let streaming = false
  try {
    const negotiate = toAuthorizationHeader(
      createNegotiateMessage(request.credentials)
    )
    // Without a probe, leg 1 is the request itself minus its body. It carries
    // the caller's headers (Accept, Range, …), since an unchallenged answer
    // becomes the call's result. A probe is a different URL, so it gets none.
    const first = await send(
      agent,
      {
        url: request.probeUrl ?? request.url,
        method: request.probeUrl ? 'GET' : request.method,
        headers: {
          ...(request.probeUrl
            ? {}
            : callerHeaders(request.headers, { withBody: false })),
          Connection: 'keep-alive',
          Authorization: negotiate,
        },
      },
      timeout,
      signal
    )

    let final: TransportResponse
    if (first.status === 401) {
      const header = first.headers['www-authenticate'] ?? ''
      let authenticate: string
      try {
        const challenge = parseChallengeMessage(extractNtlmChallenge(header))
        authenticate = toAuthorizationHeader(
          createAuthenticateMessage(challenge, request.credentials)
        )
      } catch (error) {
        if (error instanceof NtlmError && error.status === undefined)
          throw new NtlmError(error.message, { status: 401, cause: error })
        throw error
      }
      final = await send(agent, realLeg(authenticate), timeout, signal)
    } else if (request.probeUrl) {
      // The probe wasn't challenged, so the path needs no NTLM.
      final = await send(agent, realLeg(), timeout, signal)
    } else if (request.body !== undefined) {
      throw new NtlmError(
        `The server answered HTTP ${first.status} without asking for NTLM, so the request body was not sent`,
        { status: first.status }
      )
    } else {
      final = first
    }

    if (final.stream) {
      streaming = true
      final.stream.once('close', () => agent.destroy())
    }
    return final
  } finally {
    if (!streaming) agent.destroy()
  }
}
