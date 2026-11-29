import { describe, expect, it } from 'vitest'
import { NtlmError } from '../src/errors.js'
import {
  NTLM_FLAGS,
  buildAuthenticateMessage,
  computeResponses,
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  ntHash,
  ntowfV2,
  parseChallengeMessage,
  splitUser,
  toAuthorizationHeader,
  toFileTime,
} from '../src/ntlm/messages.js'
import {
  CHALLENGE_FLAGS,
  CLIENT_CHALLENGE,
  SERVER_CHALLENGE,
  TARGET_INFO,
  challengeMessage,
} from './ntlm-server.js'
import { DOMAIN, PASSWORD, USER, WORKSTATION, field } from './test-utils.js'

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex')
const seed = { clientChallenge: CLIENT_CHALLENGE, timestamp: Buffer.alloc(8) }
const credentials = {
  username: USER,
  password: PASSWORD,
  domain: DOMAIN,
  workstation: WORKSTATION,
}
const asBuffer = (bytes: Uint8Array) => Buffer.from(bytes)

describe('key derivation (MS-NLMP 4.2)', () => {
  it('computes the NT hash of the sample password', () => {
    expect(hex(ntHash(PASSWORD))).toBe('a4f49c406510bdcab6824ee7c30fd852')
  })

  it('computes NTOWFv2 for the sample user', () => {
    expect(hex(ntowfV2(USER, DOMAIN, PASSWORD))).toBe(
      '0c868a403bfd7a93a3001ef22ef02e3f'
    )
  })

  it('computes the NTLMv2 and LMv2 responses', () => {
    const challenge = parseChallengeMessage(challengeMessage())
    const { ntResponse, lmResponse } = computeResponses(
      challenge,
      USER,
      DOMAIN,
      PASSWORD,
      seed
    )
    expect(hex(ntResponse.subarray(0, 16))).toBe(
      '68cd0ab851e51c96aabc927bebef6a1c'
    )
    expect(hex(lmResponse)).toBe(
      '86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa'
    )
  })

  it('converts the Unix epoch to the Windows FILETIME 116444736000000000', () => {
    expect(toFileTime(0).readBigUInt64LE(0)).toBe(116444736000000000n)
  })
})

describe('splitUser', () => {
  it.each([
    [{ username: 'CORP\\svc' }, { user: 'svc', domain: 'CORP' }],
    [{ username: 'svc@corp.example' }, { user: 'svc', domain: 'corp.example' }],
    [
      { username: 'CORP\\svc', domain: 'OTHER' },
      { user: 'svc', domain: 'OTHER' },
    ],
    [{ username: 'svc' }, { user: 'svc', domain: '' }],
    [
      { username: 'CORP\\svc', domain: '' },
      { user: 'svc', domain: '' },
    ],
  ])('splits %j', (input, expected) => {
    expect(splitUser(input)).toEqual(expected)
  })
})

describe('createNegotiateMessage', () => {
  it('sends the domain and workstation in OEM upper case with their flags', () => {
    const message = asBuffer(
      createNegotiateMessage({ username: 'dom\\user', workstation: 'ws' })
    )
    expect(message.subarray(0, 8).toString('ascii')).toBe('NTLMSSP\0')
    expect(message.readUInt32LE(8)).toBe(1)
    const flags = message.readUInt32LE(12)
    expect(flags & NTLM_FLAGS.NegotiateUnicode).toBeTruthy()
    expect(flags & NTLM_FLAGS.NegotiateExtendedSecurity).toBeTruthy()
    expect(flags & NTLM_FLAGS.NegotiateOemDomainSupplied).toBeTruthy()
    expect(flags & NTLM_FLAGS.NegotiateOemWorkstationSupplied).toBeTruthy()
    expect(field(message, 16).toString('ascii')).toBe('DOM')
    expect(field(message, 24).toString('ascii')).toBe('WS')
  })

  it('sends neither the bytes nor the flag for an empty domain and workstation', () => {
    const message = asBuffer(createNegotiateMessage({ username: 'user' }))
    const flags = message.readUInt32LE(12)
    expect(flags & NTLM_FLAGS.NegotiateOemDomainSupplied).toBe(0)
    expect(flags & NTLM_FLAGS.NegotiateOemWorkstationSupplied).toBe(0)
    expect(message).toHaveLength(40)
  })

  it('reports Windows 10.0 build 19041, NTLMSSP revision 15', () => {
    const message = asBuffer(createNegotiateMessage({ username: 'user' }))
    expect(message[32]).toBe(10)
    expect(message[33]).toBe(0)
    expect(message.readUInt16LE(34)).toBe(19041)
    expect(message[39]).toBe(15)
  })
})

describe('extractNtlmChallenge', () => {
  it('reads a plain NTLM header', () => {
    expect(hex(extractNtlmChallenge('NTLM q80='))).toBe('abcd')
  })

  it('reads the scheme in any case', () => {
    expect(hex(extractNtlmChallenge('ntlm q80='))).toBe('abcd')
    expect(hex(extractNtlmChallenge('Negotiate, Ntlm q80='))).toBe('abcd')
  })

  it('reads NTLM from a multi-scheme header or an array', () => {
    expect(hex(extractNtlmChallenge('Negotiate, NTLM q80='))).toBe('abcd')
    expect(hex(extractNtlmChallenge(['Negotiate', 'NTLM q80=']))).toBe('abcd')
  })

  it.each(['NTLM', 'Negotiate, NTLM', 'Basic realm="x"', ''])(
    'throws NtlmError for %j',
    (header) => {
      expect(() => extractNtlmChallenge(header)).toThrow(NtlmError)
    }
  )
})

describe('parseChallengeMessage', () => {
  it('parses a Windows challenge', () => {
    const challenge = parseChallengeMessage(challengeMessage())
    expect(challenge.flags).toBe(CHALLENGE_FLAGS)
    expect(hex(challenge.serverChallenge)).toBe(hex(SERVER_CHALLENGE))
    expect(challenge.targetName).toBe('Server')
    expect(hex(challenge.targetInfo)).toBe(hex(TARGET_INFO))
  })

  it('parses a challenge without a VERSION block', () => {
    const flags = CHALLENGE_FLAGS & ~NTLM_FLAGS.NegotiateVersion
    const challenge = parseChallengeMessage(challengeMessage({ flags }))
    expect(challenge.targetName).toBe('Server')
    expect(hex(challenge.targetInfo)).toBe(hex(TARGET_INFO))
  })

  it('returns empty target info when the flag is absent', () => {
    const flags = CHALLENGE_FLAGS & ~NTLM_FLAGS.NegotiateTargetInfo
    expect(
      parseChallengeMessage(challengeMessage({ flags })).targetInfo
    ).toHaveLength(0)
  })

  it('decodes an OEM target name', () => {
    const flags =
      (CHALLENGE_FLAGS & ~NTLM_FLAGS.NegotiateUnicode) | NTLM_FLAGS.NegotiateOEM
    expect(parseChallengeMessage(challengeMessage({ flags })).targetName).toBe(
      'Server'
    )
  })

  it('throws NtlmError for bytes that are not an NTLM message', () => {
    expect(() =>
      parseChallengeMessage(Buffer.from('not ntlm at all, not even close'))
    ).toThrow(NtlmError)
  })

  it('throws NtlmError for a message of another type', () => {
    expect(() =>
      parseChallengeMessage(createNegotiateMessage({ username: 'u' }))
    ).toThrow(/type 1/)
  })

  it('throws NtlmError when a field runs past the end', () => {
    const message = challengeMessage()
    message.writeUInt16LE(0xffff, 40) // target info length
    expect(() => parseChallengeMessage(message)).toThrow(NtlmError)
  })
})

describe('buildAuthenticateMessage', () => {
  const challenge = parseChallengeMessage(challengeMessage())

  it('carries the MS-NLMP NTLMv2 and LMv2 responses, domain, user and workstation', () => {
    const message = buildAuthenticateMessage(challenge, credentials, seed)
    expect(message.subarray(0, 8).toString('ascii')).toBe('NTLMSSP\0')
    expect(message.readUInt32LE(8)).toBe(3)
    expect(hex(field(message, 12))).toBe(
      '86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa'
    )
    const nt = field(message, 20)
    expect(hex(nt.subarray(0, 16))).toBe('68cd0ab851e51c96aabc927bebef6a1c')
    expect(hex(nt.subarray(16))).toBe(
      '0101000000000000' +
        '0000000000000000' +
        'aaaaaaaaaaaaaaaa' +
        '00000000' +
        hex(TARGET_INFO) +
        '00000000'
    )
    expect(field(message, 28).toString('utf16le')).toBe(DOMAIN)
    expect(field(message, 36).toString('utf16le')).toBe(USER)
    expect(field(message, 44).toString('utf16le')).toBe(WORKSTATION)
    expect(field(message, 52)).toHaveLength(0)
  })

  it('echoes the server target-info and key-strength flags', () => {
    const flags = buildAuthenticateMessage(
      challenge,
      credentials,
      seed
    ).readUInt32LE(60)
    expect(flags & NTLM_FLAGS.NegotiateUnicode).toBeTruthy()
    expect(flags & NTLM_FLAGS.NegotiateTargetInfo).toBeTruthy()
    expect(flags & NTLM_FLAGS.Negotiate128).toBeTruthy()
    expect((flags & NTLM_FLAGS.Negotiate56) >>> 0).toBe(NTLM_FLAGS.Negotiate56)
  })

  it('sends OEM upper-case strings to a server without Unicode', () => {
    const oem = parseChallengeMessage(
      challengeMessage({
        flags:
          (CHALLENGE_FLAGS & ~NTLM_FLAGS.NegotiateUnicode) |
          NTLM_FLAGS.NegotiateOEM,
      })
    )
    const message = buildAuthenticateMessage(oem, credentials, seed)
    expect(field(message, 28).toString('ascii')).toBe('DOMAIN')
    expect(field(message, 36).toString('ascii')).toBe(USER)
    expect(message.readUInt32LE(60) & NTLM_FLAGS.NegotiateOEM).toBeTruthy()
  })

  it('refuses an NTLMv1-only challenge rather than downgrading', () => {
    const v1 = parseChallengeMessage(
      challengeMessage({
        flags: CHALLENGE_FLAGS & ~NTLM_FLAGS.NegotiateTargetInfo,
      })
    )
    expect(() => buildAuthenticateMessage(v1, credentials, seed)).toThrow(
      /NTLMv2 is required/
    )
  })

  it('refuses a seed that is not 8 bytes each', () => {
    expect(() =>
      buildAuthenticateMessage(challenge, credentials, {
        clientChallenge: Buffer.alloc(4),
        timestamp: Buffer.alloc(8),
      })
    ).toThrow(NtlmError)
  })
})

describe('createAuthenticateMessage', () => {
  it('draws a fresh client challenge for each message', () => {
    const challenge = parseChallengeMessage(challengeMessage())
    expect(hex(createAuthenticateMessage(challenge, credentials))).not.toBe(
      hex(createAuthenticateMessage(challenge, credentials))
    )
  })
})

describe('toAuthorizationHeader', () => {
  it('formats NTLM <base64>', () => {
    expect(toAuthorizationHeader(Buffer.from('abcd', 'hex'))).toBe('NTLM q80=')
  })
})
