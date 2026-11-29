/**
 * NTLM message construction and parsing (MS-NLMP), NTLMv2 only.
 *
 * NTLMv1 and LM responses are not implemented: they need single DES, which
 * OpenSSL 3 no longer exposes by default, and any server worth talking to
 * negotiates extended session security and so NTLMv2. A challenge without
 * target info is refused rather than downgraded.
 *
 * Builders return `Uint8Array` rather than `Buffer` in their signatures, so
 * the published types don't depend on the `Buffer` generics of a caller's
 * `@types/node`. The values are Buffers at runtime.
 */
import { createHmac, randomBytes } from 'node:crypto'
import { NtlmError } from '../errors.js'
import type { NtlmCredentials } from '../types.js'
import { md4 } from './md4.js'

/** NEGOTIATE flags (MS-NLMP 2.2.2.5). */
export const NTLM_FLAGS = {
  NegotiateUnicode: 0x00000001,
  NegotiateOEM: 0x00000002,
  RequestTarget: 0x00000004,
  NegotiateNTLM: 0x00000200,
  NegotiateOemDomainSupplied: 0x00001000,
  NegotiateOemWorkstationSupplied: 0x00002000,
  NegotiateAlwaysSign: 0x00008000,
  TargetTypeDomain: 0x00010000,
  TargetTypeServer: 0x00020000,
  NegotiateExtendedSecurity: 0x00080000,
  NegotiateTargetInfo: 0x00800000,
  NegotiateVersion: 0x02000000,
  Negotiate128: 0x20000000,
  Negotiate56: 0x80000000,
} as const

// What the client offers in the NEGOTIATE_MESSAGE: Unicode or OEM strings,
// NTLMv2 through extended session security. The two "supplied" flags are
// cleared when the field is empty (MS-NLMP 2.2.1.1).
const NEGOTIATE_FLAGS =
  NTLM_FLAGS.NegotiateUnicode |
  NTLM_FLAGS.NegotiateOEM |
  NTLM_FLAGS.RequestTarget |
  NTLM_FLAGS.NegotiateNTLM |
  NTLM_FLAGS.NegotiateOemDomainSupplied |
  NTLM_FLAGS.NegotiateOemWorkstationSupplied |
  NTLM_FLAGS.NegotiateAlwaysSign |
  NTLM_FLAGS.NegotiateExtendedSecurity |
  NTLM_FLAGS.NegotiateVersion |
  NTLM_FLAGS.Negotiate128 |
  NTLM_FLAGS.Negotiate56

const SIGNATURE = Buffer.from('NTLMSSP\0', 'ascii')

// VERSION structure: Windows 10.0 build 19041, NTLMSSP revision 15. It is
// informational only; a supported Windows reads better in server logs than XP.
const VERSION = Buffer.from([0x0a, 0x00, 0x61, 0x4a, 0x00, 0x00, 0x00, 0x0f])

/** The parsed CHALLENGE_MESSAGE (type 2) a server sends with its 401. */
export type NtlmChallenge = {
  /** Negotiate flags the server chose. */
  flags: number
  /** The 8-byte server challenge. */
  serverChallenge: Uint8Array
  /** The server's target name (domain or server), decoded. */
  targetName: string
  /** The raw AV_PAIR list, echoed into the NTLMv2 response. Empty when the server sent none. */
  targetInfo: Uint8Array
}

/** Inputs that make the NTLMv2 responses deterministic; production draws them fresh. */
export type ResponseSeed = {
  /** 8 random bytes. */
  clientChallenge: Uint8Array
  /** 8-byte Windows FILETIME. */
  timestamp: Uint8Array
}

function asBuffer(bytes: Uint8Array): Buffer {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
}

/** Splits `DOMAIN\user` or `user@domain`; an explicit `domain` wins. */
export function splitUser(
  credentials: Pick<NtlmCredentials, 'username' | 'domain'>
): { user: string; domain: string } {
  const { username } = credentials
  let user = username
  // An explicit domain wins, even an empty one (for a server-local account).
  const explicit = credentials.domain
  let domain = explicit ?? ''
  const backslash = username.indexOf('\\')
  const at = username.indexOf('@')
  if (backslash >= 0) {
    if (explicit === undefined) domain = username.slice(0, backslash)
    user = username.slice(backslash + 1)
  } else if (at >= 0) {
    if (explicit === undefined) domain = username.slice(at + 1)
    user = username.slice(0, at)
  }
  return { user, domain }
}

/** Writes a `Len / MaxLen / Offset` security buffer descriptor at `pos`. */
function writeSecurityBuffer(
  buf: Buffer,
  pos: number,
  length: number,
  offset: number
): void {
  buf.writeUInt16LE(length, pos)
  buf.writeUInt16LE(length, pos + 2)
  buf.writeUInt32LE(offset, pos + 4)
}

/** Reads the field a security buffer descriptor at `pos` points to, refusing one that overruns the message. */
function readSecurityBuffer(buf: Buffer, pos: number): Buffer {
  if (pos + 8 > buf.length) {
    throw new NtlmError('The NTLM challenge is truncated')
  }
  const length = buf.readUInt16LE(pos)
  const offset = buf.readUInt32LE(pos + 4)
  if (length === 0) return Buffer.alloc(0)
  if (offset + length > buf.length) {
    throw new NtlmError(
      'An NTLM challenge field runs past the end of the message'
    )
  }
  return buf.subarray(offset, offset + length)
}

/**
 * Builds the NEGOTIATE_MESSAGE (type 1) that opens the handshake.
 *
 * @param credentials The account. Only the domain and workstation are sent.
 * @returns The message bytes, for {@link toAuthorizationHeader}.
 */
export function createNegotiateMessage(
  credentials: Pick<NtlmCredentials, 'username' | 'domain' | 'workstation'>
): Uint8Array {
  const { domain } = splitUser(credentials)
  const domainBytes = Buffer.from(domain.toUpperCase(), 'ascii')
  const workstationBytes = Buffer.from(
    (credentials.workstation ?? '').toUpperCase(),
    'ascii'
  )

  let flags: number = NEGOTIATE_FLAGS
  if (domainBytes.length === 0) flags &= ~NTLM_FLAGS.NegotiateOemDomainSupplied
  if (workstationBytes.length === 0)
    flags &= ~NTLM_FLAGS.NegotiateOemWorkstationSupplied

  const headerLength = 32 + VERSION.length
  const buf = Buffer.alloc(
    headerLength + domainBytes.length + workstationBytes.length
  )
  SIGNATURE.copy(buf, 0)
  buf.writeUInt32LE(1, 8)
  buf.writeUInt32LE(flags >>> 0, 12)
  writeSecurityBuffer(buf, 16, domainBytes.length, headerLength)
  writeSecurityBuffer(
    buf,
    24,
    workstationBytes.length,
    headerLength + domainBytes.length
  )
  VERSION.copy(buf, 32)
  domainBytes.copy(buf, headerLength)
  workstationBytes.copy(buf, headerLength + domainBytes.length)
  return buf
}

/**
 * Picks the NTLM challenge out of a `WWW-Authenticate` header, which may
 * list several schemes (`Negotiate, NTLM TlRMTVNT…`) or arrive as an array.
 *
 * @param header The `WWW-Authenticate` value(s) of the 401.
 * @returns The decoded challenge bytes, for {@link parseChallengeMessage}.
 * @throws {NtlmError} When the header carries no NTLM challenge, including a
 *   bare `NTLM` with no token.
 */
export function extractNtlmChallenge(
  header: string | readonly string[]
): Uint8Array {
  const value = typeof header === 'string' ? header : header.join(', ')
  // Auth schemes are case-insensitive (RFC 9110 section 11.1).
  const match = /(?:^|[,\s])NTLM\s+([A-Za-z0-9+/=]+)/i.exec(value)
  if (!match?.[1]) {
    throw new NtlmError('The server did not offer an NTLM challenge')
  }
  return Buffer.from(match[1], 'base64')
}

/**
 * Parses a CHALLENGE_MESSAGE (type 2).
 *
 * @param message The bytes from {@link extractNtlmChallenge}.
 * @returns The server's flags, challenge, target name and target info.
 * @throws {NtlmError} When the bytes are not a type 2 message, or a field
 *   runs past its end.
 */
export function parseChallengeMessage(message: Uint8Array): NtlmChallenge {
  const buf = asBuffer(message)
  if (buf.length < 32 || !buf.subarray(0, 8).equals(SIGNATURE)) {
    throw new NtlmError('The server did not send an NTLM message')
  }
  const type = buf.readUInt32LE(8)
  if (type !== 2) {
    throw new NtlmError(`Expected an NTLM challenge (type 2), got type ${type}`)
  }
  const flags = buf.readUInt32LE(20)
  const unicode = (flags & NTLM_FLAGS.NegotiateUnicode) !== 0
  const targetName = readSecurityBuffer(buf, 12).toString(
    unicode ? 'utf16le' : 'ascii'
  )
  const targetInfo =
    (flags & NTLM_FLAGS.NegotiateTargetInfo) !== 0 && buf.length >= 48
      ? Buffer.from(readSecurityBuffer(buf, 40))
      : Buffer.alloc(0)
  return {
    flags,
    serverChallenge: Buffer.from(buf.subarray(24, 32)),
    targetName,
    targetInfo,
  }
}

function hmacMd5(key: Uint8Array, ...data: Uint8Array[]): Buffer {
  const hmac = createHmac('md5', key)
  for (const part of data) hmac.update(part)
  return hmac.digest()
}

/** NTOWFv1: MD4 of the UTF-16LE password. */
export function ntHash(password: string): Buffer {
  return md4(Buffer.from(password, 'utf16le'))
}

/** NTOWFv2: HMAC-MD5 keyed by the NT hash, over the upper-cased user name and the domain. */
export function ntowfV2(
  user: string,
  domain: string,
  password: string
): Buffer {
  return hmacMd5(
    ntHash(password),
    Buffer.from(user.toUpperCase() + domain, 'utf16le')
  )
}

/** Windows FILETIME (100 ns ticks since 1601-01-01) for a JavaScript epoch millisecond value, 8 bytes LE. */
export function toFileTime(epochMs: number): Buffer {
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64LE((BigInt(epochMs) + 11644473600000n) * 10000n, 0)
  return buf
}

/** The NTLMv2 and LMv2 responses to a server challenge (MS-NLMP 3.3.2). */
export function computeResponses(
  challenge: NtlmChallenge,
  user: string,
  domain: string,
  password: string,
  seed: ResponseSeed
): { ntResponse: Buffer; lmResponse: Buffer } {
  const responseKey = ntowfV2(user, domain, password)
  // NTLMv2_CLIENT_CHALLENGE, the "temp" of MS-NLMP 3.3.2.
  const blob = Buffer.concat([
    Buffer.from([0x01, 0x01, 0, 0, 0, 0, 0, 0]), // RespType, HiRespType, Reserved1, Reserved2
    seed.timestamp,
    seed.clientChallenge,
    Buffer.alloc(4), // Reserved3
    challenge.targetInfo,
    Buffer.alloc(4), // Reserved4
  ])
  const ntProof = hmacMd5(responseKey, challenge.serverChallenge, blob)
  return {
    ntResponse: Buffer.concat([ntProof, blob]),
    lmResponse: Buffer.concat([
      hmacMd5(responseKey, challenge.serverChallenge, seed.clientChallenge),
      seed.clientChallenge,
    ]),
  }
}

/**
 * Builds the AUTHENTICATE_MESSAGE (type 3) with a given seed. The public
 * {@link createAuthenticateMessage} draws a fresh one.
 */
export function buildAuthenticateMessage(
  challenge: NtlmChallenge,
  credentials: NtlmCredentials,
  seed: ResponseSeed
): Buffer {
  if (challenge.targetInfo.length === 0) {
    throw new NtlmError(
      'The server offered only NTLMv1 (its challenge has no target info); NTLMv2 is required'
    )
  }
  if (seed.clientChallenge.length !== 8 || seed.timestamp.length !== 8) {
    throw new NtlmError(
      'The client challenge and timestamp must be 8 bytes each'
    )
  }

  const { user, domain } = splitUser(credentials)
  const workstation = credentials.workstation ?? ''
  // A server that turned Unicode off gets OEM strings, upper-cased as Windows sends them.
  const unicode = (challenge.flags & NTLM_FLAGS.NegotiateUnicode) !== 0
  const encoding: BufferEncoding = unicode ? 'utf16le' : 'ascii'
  const domainBytes = Buffer.from(
    unicode ? domain : domain.toUpperCase(),
    encoding
  )
  const userBytes = Buffer.from(user, encoding)
  const workstationBytes = Buffer.from(
    unicode ? workstation : workstation.toUpperCase(),
    encoding
  )
  const { ntResponse, lmResponse } = computeResponses(
    challenge,
    user,
    domain,
    credentials.password,
    seed
  )
  const sessionKey = Buffer.alloc(0)

  // Echo the server's choices for target info and key strength.
  const flags =
    (unicode ? NTLM_FLAGS.NegotiateUnicode : NTLM_FLAGS.NegotiateOEM) |
    NTLM_FLAGS.RequestTarget |
    NTLM_FLAGS.NegotiateNTLM |
    NTLM_FLAGS.NegotiateAlwaysSign |
    NTLM_FLAGS.NegotiateExtendedSecurity |
    NTLM_FLAGS.NegotiateVersion |
    (challenge.flags & NTLM_FLAGS.NegotiateTargetInfo) |
    (challenge.flags & NTLM_FLAGS.Negotiate128) |
    (challenge.flags & NTLM_FLAGS.Negotiate56)

  const headerLength = 64 + VERSION.length
  // Payload order and the descriptor each fills: domain, user, workstation, LM, NT, session key.
  const parts: [number, Buffer][] = [
    [28, domainBytes],
    [36, userBytes],
    [44, workstationBytes],
    [12, lmResponse],
    [20, ntResponse],
    [52, sessionKey],
  ]
  const buf = Buffer.alloc(
    headerLength + parts.reduce((n, [, part]) => n + part.length, 0)
  )
  SIGNATURE.copy(buf, 0)
  buf.writeUInt32LE(3, 8)
  let offset = headerLength
  for (const [pos, part] of parts) {
    writeSecurityBuffer(buf, pos, part.length, offset)
    part.copy(buf, offset)
    offset += part.length
  }
  buf.writeUInt32LE(flags >>> 0, 60)
  VERSION.copy(buf, 64)
  return buf
}

/**
 * Builds the AUTHENTICATE_MESSAGE (type 3) answering a server challenge with
 * NTLMv2. Each call draws a fresh client challenge and timestamp.
 *
 * @param challenge The parsed challenge from {@link parseChallengeMessage}.
 * @param credentials The account to authenticate as.
 * @returns The message bytes, for {@link toAuthorizationHeader}.
 * @throws {NtlmError} When the challenge has no target info (an NTLMv1-only
 *   server). The package never downgrades.
 */
export function createAuthenticateMessage(
  challenge: NtlmChallenge,
  credentials: NtlmCredentials
): Uint8Array {
  return buildAuthenticateMessage(challenge, credentials, {
    clientChallenge: randomBytes(8),
    timestamp: toFileTime(Date.now()),
  })
}

/**
 * Formats a type 1 or type 3 message for the `Authorization` header.
 *
 * @param message The message bytes.
 * @returns `NTLM <base64>`.
 */
export function toAuthorizationHeader(message: Uint8Array): string {
  return `NTLM ${asBuffer(message).toString('base64')}`
}
