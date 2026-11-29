import { describe, expect, it } from 'vitest'
import { NtlmError as RootNtlmError } from '../src/index.js'
import * as protocol from '../src/protocol.js'
import { CHALLENGE_FLAGS, challengeMessage } from './ntlm-server.js'
import { DOMAIN, PASSWORD, USER, decodeHeader, field } from './test-utils.js'

const {
  NtlmError,
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
} = protocol

const credentials = { username: `${DOMAIN}\\${USER}`, password: PASSWORD }
const TARGET_INFO_FLAG = 0x00800000

describe('the protocol entry', () => {
  it('exports the message functions and NtlmError, and nothing internal', () => {
    expect(Object.keys(protocol).sort()).toEqual([
      'NtlmError',
      'createAuthenticateMessage',
      'createNegotiateMessage',
      'extractNtlmChallenge',
      'parseChallengeMessage',
      'toAuthorizationHeader',
    ])
  })

  it('shares NtlmError with the root entry', () => {
    expect(NtlmError).toBe(RootNtlmError)
  })

  it('runs a handshake round trip', () => {
    const type1 = decodeHeader(
      toAuthorizationHeader(createNegotiateMessage(credentials))
    )
    expect(type1.readUInt32LE(8)).toBe(1)

    const header = `Negotiate, NTLM ${challengeMessage().toString('base64')}`
    const challenge = parseChallengeMessage(extractNtlmChallenge(header))
    expect(challenge.targetName).toBe('Server')

    const type3 = decodeHeader(
      toAuthorizationHeader(createAuthenticateMessage(challenge, credentials))
    )
    expect(type3.readUInt32LE(8)).toBe(3)
    expect(field(type3, 28).toString('utf16le')).toBe(DOMAIN)
    expect(field(type3, 36).toString('utf16le')).toBe(USER)
  })

  it('throws NtlmError for a header with no NTLM challenge', () => {
    expect(() => extractNtlmChallenge('Basic realm="x"')).toThrow(NtlmError)
  })

  it('throws NtlmError for bytes that are not a challenge', () => {
    expect(() => parseChallengeMessage(new Uint8Array(8))).toThrow(NtlmError)
  })

  it('throws NtlmError, rather than downgrading, for an NTLMv1-only challenge', () => {
    const v1 = parseChallengeMessage(
      challengeMessage({ flags: CHALLENGE_FLAGS & ~TARGET_INFO_FLAG })
    )
    expect(() => createAuthenticateMessage(v1, credentials)).toThrow(NtlmError)
  })
})
