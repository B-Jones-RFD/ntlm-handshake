import { toFailure } from '../errors.js'
import { assertOk, ntlmRequest } from '../ntlm/index.js'
import { resolveOptions } from '../options.js'
import { success } from '../result.js'
import { withRetry } from '../retry.js'
import { checkCallOptions } from './callOptions.js'
import type {
  ActionFactory,
  NtlmConnection,
  NtlmConnectionOptions,
  TestConnectionAction,
  TestConnectionOptions,
} from '../types.js'

/**
 * Proves the credentials work with one authenticated `GET` of the
 * connection's `url`.
 *
 * Factory form of {@link NtlmConnection.testConnection}: call it with your
 * {@link NtlmConnectionOptions} to get a reusable action. See that member for
 * the full parameter and return documentation.
 *
 * @see https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d32cc-88f9-4483-9bf2-b273055038ce
 * @throws {TypeError} When `options` are malformed (see `validateNtlmOptions`).
 */
export const testConnection: ActionFactory<TestConnectionAction> = (
  options
) => {
  const resolved = resolveOptions(options)
  return async (call?: TestConnectionOptions) => {
    // Checked before retry reads `signal`, so a malformed call can't reject.
    try {
      checkCallOptions(call ?? {})
    } catch (error) {
      return toFailure('testConnection', error)
    }
    const { timeout, signal } = call ?? {}
    return withRetry(resolved.retry, signal, async () => {
      try {
        const response = await ntlmRequest({
          url: resolved.url,
          method: 'GET',
          credentials: resolved.credentials,
          timeout: timeout ?? resolved.timeout,
          signal,
          agentOptions: resolved.agentOptions,
        })
        assertOk(response)
        return success(undefined)
      } catch (error) {
        return toFailure('testConnection', error)
      }
    })
  }
}
