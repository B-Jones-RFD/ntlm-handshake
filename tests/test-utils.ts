import type { Failure, NtlmConnectionOptions } from '../src/types.js'

// The MS-NLMP 4.2 sample account.
export const USER = 'User'
export const DOMAIN = 'Domain'
export const PASSWORD = 'Password'
export const WORKSTATION = 'COMPUTER'

/** Connection options for `url`, with the sample account. */
export function connectionOptions(
  url: string,
  overrides: Partial<NtlmConnectionOptions> = {}
): NtlmConnectionOptions {
  return {
    url,
    username: `${DOMAIN}\\${USER}`,
    password: PASSWORD,
    ...overrides,
  }
}

/** A failure with the given code and status. */
export function failureOf(code: Failure['code'], status?: number): Failure {
  return {
    success: false,
    error: `Error in test: ${code}`,
    code,
    ...(status === undefined ? {} : { status }),
  }
}

/** Reads the field a security buffer descriptor at `pos` points to. */
export function field(message: Buffer, pos: number): Buffer {
  const length = message.readUInt16LE(pos)
  const offset = message.readUInt32LE(pos + 4)
  return message.subarray(offset, offset + length)
}

/** Decodes an `NTLM <base64>` header. */
export function decodeHeader(header: string | undefined): Buffer {
  if (!header?.startsWith('NTLM '))
    throw new Error(`Not an NTLM header: ${header}`)
  return Buffer.from(header.slice(5), 'base64')
}
