import type { AgentOptions } from 'node:https'
import type {
  NtlmConnectionOptions,
  NtlmCredentials,
  RetryOptions,
} from './types.js'

// 30 s per leg, so a stalled server can't hang a caller indefinitely.
const DEFAULT_TIMEOUT_MS = 30_000

/** Connection options with defaults applied. Internal. */
export type ResolvedOptions = {
  url: URL
  credentials: NtlmCredentials
  timeout: number
  agentOptions: AgentOptions | undefined
  retry: RetryOptions | undefined
}

function shown(value: unknown): string {
  return typeof value === 'string' ? `'${value}'` : String(value)
}

function isPlainObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Checks the shape of connection options and throws a `TypeError` naming the
 * first bad option and the value it got (never the password's). Catches a
 * misconfiguration at startup rather than as an opaque failure on the first
 * call.
 *
 * @param options The options to check.
 * @throws {TypeError} When an option is missing or malformed.
 */
export function validateNtlmOptions(options: NtlmConnectionOptions): void {
  if (!isPlainObject(options))
    throw new TypeError(
      `NtlmConnectionOptions must be an object (got ${shown(options)})`
    )
  const { url, username, password, domain, workstation, timeout } = options

  if (typeof url !== 'string')
    throw new TypeError(
      `NtlmConnectionOptions.url must be a string (got ${shown(url)})`
    )
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    throw new TypeError(
      `NtlmConnectionOptions.url must be an absolute URL (got ${shown(url)})`
    )
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')
    throw new TypeError(
      `NtlmConnectionOptions.url must use http: or https: (got '${parsed.protocol}')`
    )
  // Node would send user info in the URL as Basic credentials, outside the handshake.
  if (parsed.username !== '' || parsed.password !== '')
    throw new TypeError(
      'NtlmConnectionOptions.url must not contain user info; set username and password instead'
    )

  if (typeof username !== 'string' || username.length === 0)
    throw new TypeError(
      `NtlmConnectionOptions.username must be a non-empty string (got ${shown(username)})`
    )
  if (typeof password !== 'string' || password.length === 0)
    throw new TypeError(
      'NtlmConnectionOptions.password must be a non-empty string'
    )
  if (domain !== undefined && typeof domain !== 'string')
    throw new TypeError(
      `NtlmConnectionOptions.domain must be a string (got ${shown(domain)})`
    )
  if (workstation !== undefined && typeof workstation !== 'string')
    throw new TypeError(
      `NtlmConnectionOptions.workstation must be a string (got ${shown(workstation)})`
    )
  if (
    timeout !== undefined &&
    (typeof timeout !== 'number' || !Number.isInteger(timeout) || timeout <= 0)
  )
    throw new TypeError(
      `NtlmConnectionOptions.timeout must be a positive integer of milliseconds (got ${shown(timeout)})`
    )
  if (
    options.agentOptions !== undefined &&
    !isPlainObject(options.agentOptions)
  )
    throw new TypeError(
      `NtlmConnectionOptions.agentOptions must be an object (got ${shown(options.agentOptions)})`
    )
  if (options.retry !== undefined && !isPlainObject(options.retry))
    throw new TypeError(
      `NtlmConnectionOptions.retry must be an object (got ${shown(options.retry)})`
    )
}

/** Validates `options` and applies the defaults. Internal. */
export function resolveOptions(
  options: NtlmConnectionOptions
): ResolvedOptions {
  validateNtlmOptions(options)
  const { username, password, domain, workstation } = options
  return {
    url: new URL(options.url),
    credentials: {
      username,
      password,
      ...(domain === undefined ? {} : { domain }),
      ...(workstation === undefined ? {} : { workstation }),
    },
    timeout: options.timeout ?? DEFAULT_TIMEOUT_MS,
    agentOptions: options.agentOptions,
    retry: options.retry,
  }
}
