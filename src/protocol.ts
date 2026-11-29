/**
 * The NTLMv2 messages on their own, for callers with their own HTTP
 * transport (undici, a proxy, a test server). Import from
 * `@b-jones-rfd/ntlm-handshake/protocol`.
 *
 * Unlike the connection, these are pure functions that throw
 * {@link NtlmError} on malformed input. NTLM authenticates the TCP
 * connection, not the request: send the type 1 message, read the 401's
 * challenge, and send the type 3 message with the real request, all on one
 * keep-alive socket.
 *
 * @example
 * import {
 *   createAuthenticateMessage,
 *   createNegotiateMessage,
 *   extractNtlmChallenge,
 *   parseChallengeMessage,
 *   toAuthorizationHeader,
 * } from '@b-jones-rfd/ntlm-handshake/protocol'
 *
 * const credentials = { username: 'CONTOSO\\jsmith', password: process.env.NTLM_PASSWORD! }
 * const type1 = toAuthorizationHeader(createNegotiateMessage(credentials))
 * // … send type1, read the 401's WWW-Authenticate header on the same socket …
 * const challenge = parseChallengeMessage(extractNtlmChallenge(wwwAuthenticate))
 * const type3 = toAuthorizationHeader(createAuthenticateMessage(challenge, credentials))
 * // … send the real request with `Authorization: type3` on that socket.
 *
 * @module
 */
export {
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
  type NtlmChallenge,
} from './ntlm/messages.js'
export type { NtlmCredentials } from './types.js'
export { NtlmError } from './errors.js'
