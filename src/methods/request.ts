import { Readable } from 'node:stream'
import { InvalidRequestError, toFailure } from '../errors.js'
import { assertOk, ntlmRequest } from '../ntlm/index.js'
import { resolveOptions } from '../options.js'
import { checkCallOptions, isPlainObject } from './callOptions.js'
import { resolveRequestUrl } from '../requestUrl.js'
import { success } from '../result.js'
import { withRetry } from '../retry.js'
import type {
  ActionFactory,
  NtlmConnection,
  NtlmConnectionOptions,
  NtlmResponse,
  RequestAction,
  RequestOptions,
  Result,
} from '../types.js'

const RESPONSE_TYPES = new Set(['text', 'buffer', 'stream'])
// An HTTP method is a token (RFC 9110 section 5.6.2).
const METHOD = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
// Only reads are retried (they are safe to repeat).
const RETRYABLE_METHODS = new Set(['GET', 'HEAD'])

/** Refuses malformed per-call options before any I/O. */
function checkCall(call: RequestOptions): void {
  checkCallOptions(call)
  const { method, headers, body, responseType } = call
  if (
    method !== undefined &&
    (typeof method !== 'string' || !METHOD.test(method))
  )
    throw new InvalidRequestError(`'method' must be an HTTP method name`)
  if (headers !== undefined && !isPlainObject(headers))
    throw new InvalidRequestError(`'headers' must be an object`)
  if (
    body !== undefined &&
    typeof body !== 'string' &&
    !(body instanceof Uint8Array) &&
    !(body instanceof Readable)
  )
    throw new InvalidRequestError(
      `'body' must be a string, a Uint8Array or a Readable`
    )
  if (responseType !== undefined && !RESPONSE_TYPES.has(responseType))
    throw new InvalidRequestError(
      `'responseType' must be 'text', 'buffer' or 'stream'`
    )
}

/**
 * Sends one NTLM-authenticated request to a path on the connection's origin.
 *
 * Factory form of {@link NtlmConnection.request}: call it with your
 * {@link NtlmConnectionOptions} to get a reusable action. See that member for
 * the full parameter and return documentation.
 *
 * @see https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce
 * @throws {TypeError} When `options` are malformed (see `validateNtlmOptions`).
 */
export const request: ActionFactory<RequestAction> = (options) => {
  const resolved = resolveOptions(options)

  async function once(
    call: RequestOptions
  ): Promise<Result<NtlmResponse<string | Uint8Array | Readable>>> {
    try {
      const url = resolveRequestUrl(resolved.url, call.path)
      const probeUrl =
        call.probePath === undefined
          ? undefined
          : resolveRequestUrl(resolved.url, call.probePath, 'probePath')
      const responseType = call.responseType ?? 'text'

      const response = await ntlmRequest({
        url,
        method: call.method ?? 'GET',
        credentials: resolved.credentials,
        timeout: call.timeout ?? resolved.timeout,
        headers: call.headers,
        body: call.body,
        stream: responseType === 'stream',
        probeUrl,
        signal: call.signal,
        agentOptions: resolved.agentOptions,
      })
      assertOk(response)

      const body =
        responseType === 'stream'
          ? // An unchallenged response was already read in full; hand it over as a stream too.
            (response.stream ??
            Readable.from([response.body], { objectMode: false }))
          : responseType === 'buffer'
            ? response.body
            : response.body.toString('utf8')
      return success({
        status: response.status,
        headers: response.headers,
        body,
      })
    } catch (error) {
      return toFailure('request', error)
    }
  }

  const action = async (call: RequestOptions) => {
    // Checked once, before retry reads `signal`, so a malformed call can't reject.
    try {
      checkCall(call)
    } catch (error) {
      return toFailure('request', error)
    }
    const repeatable =
      RETRYABLE_METHODS.has((call.method ?? 'GET').toUpperCase()) &&
      !(call.body instanceof Readable)
    return repeatable
      ? withRetry(resolved.retry, call.signal, () => once(call))
      : once(call)
  }
  // One implementation serves every overload; the body follows responseType at runtime.
  return action as RequestAction
}
