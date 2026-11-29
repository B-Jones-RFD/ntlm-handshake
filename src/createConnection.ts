import { createConnectionContext } from './context.js'
import * as methods from './methods/index.js'
import { validateNtlmOptions } from './options.js'
import type { NtlmConnection, NtlmConnectionOptions, Result } from './types.js'

export { validateNtlmOptions } from './options.js'

/**
 * Binds every action to one NTLM host.
 *
 * Credentials are captured in closures and used on each call, and only ever
 * sent to the origin of `url`. Creating a connection performs no network
 * I/O; it does validate the shape of `options`, and throws a `TypeError` for
 * a misconfiguration.
 *
 * @param options The host's URL and the account to authenticate as.
 * @returns An {@link NtlmConnection} whose methods each resolve to a
 *   {@link Result} and never throw.
 * @throws {TypeError} When `options` are malformed.
 * @example
 * import { createNtlmConnection } from '@b-jones-rfd/ntlm-handshake'
 *
 * const connection = createNtlmConnection({
 *   url: 'https://intranet.contoso.local/',
 *   username: 'CONTOSO\\jsmith',
 *   password: process.env.NTLM_PASSWORD!,
 * })
 *
 * const res = await connection.testConnection()
 * if (!res.success) console.error(res.code, res.error)
 *
 * const page = await connection.request({ path: 'default.aspx' })
 * if (page.success) console.log(page.data.status, page.data.body.length)
 */
export function createNtlmConnection(
  options: NtlmConnectionOptions
): NtlmConnection {
  validateNtlmOptions(options)
  const context = createConnectionContext(options)
  return {
    request: methods.request(options, context),
    testConnection: methods.testConnection(options, context),
  }
}
