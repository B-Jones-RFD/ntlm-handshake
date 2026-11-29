import type { ConnectionContext, NtlmConnectionOptions } from './types.js'

/**
 * Creates the state shared between actions on one connection.
 * `createNtlmConnection` calls this for you. Each call does its own
 * handshake, so the context holds nothing yet; it exists so standalone
 * factories can share one, and later releases can keep state in it without
 * changing their signatures.
 *
 * @param _options The connection's options.
 * @returns A {@link ConnectionContext} to pass to standalone factories.
 */
export function createConnectionContext(
  _options: NtlmConnectionOptions
): ConnectionContext {
  return {}
}
