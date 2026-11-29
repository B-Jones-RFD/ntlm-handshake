import { describe, expect, it } from 'vitest'
import {
  HttpStatusError,
  InvalidRequestError,
  NtlmError,
  TimeoutError,
  parseRetryAfter,
  toFailure,
} from '../src/errors.js'

const coded = (code: string) => Object.assign(new Error(code), { code })

describe('toFailure', () => {
  it('prefixes the action name', () => {
    expect(toFailure('testConnection', new Error('boom')).error).toBe(
      'Error in testConnection: boom'
    )
  })

  it.each([401, 403])(
    'classifies HTTP %i as AUTH with its status',
    (status) => {
      const failure = toFailure('a', new HttpStatusError(status, '', {}))
      expect(failure).toMatchObject({ code: 'AUTH', status })
      expect(failure).not.toHaveProperty('details')
    }
  )

  it('classifies another status as HTTP, with the body and Retry-After', () => {
    const failure = toFailure(
      'a',
      new HttpStatusError(503, 'busy', { 'retry-after': '2' })
    )
    expect(failure).toEqual({
      success: false,
      error: 'Error in a: HTTP 503: busy',
      code: 'HTTP',
      status: 503,
      details: 'busy',
      retryAfterMs: 2000,
    })
  })

  it('classifies a refused call as INVALID_REQUEST', () => {
    expect(
      toFailure('request', new InvalidRequestError("'path' must be a string"))
    ).toEqual({
      success: false,
      error: "Error in request: 'path' must be a string",
      code: 'INVALID_REQUEST',
    })
  })

  it('classifies NtlmError as PROTOCOL, keeping its status', () => {
    expect(toFailure('a', new NtlmError('no NTLM', { status: 401 }))).toEqual({
      success: false,
      error: 'Error in a: no NTLM',
      code: 'PROTOCOL',
      status: 401,
    })
  })

  it.each([
    ['TIMEOUT', new TimeoutError('idle')],
    ['ABORTED', Object.assign(new Error('aborted'), { name: 'AbortError' })],
    ['NETWORK', coded('ECONNREFUSED')],
    ['NETWORK', coded('ENOTFOUND')],
    ['NETWORK', coded('UNABLE_TO_VERIFY_LEAF_SIGNATURE')],
    ['NETWORK', coded('ERR_TLS_CERT_ALTNAME_INVALID')],
    ['UNKNOWN', new Error('other')],
    ['UNKNOWN', 'a string'],
  ])('classifies %s', (code, error) => {
    expect(toFailure('a', error).code).toBe(code)
  })
})

describe('parseRetryAfter', () => {
  const now = Date.parse('2026-01-01T00:00:00Z')

  it('reads delay-seconds', () => {
    expect(parseRetryAfter('3', now)).toBe(3000)
  })

  it('reads an HTTP date, never negative', () => {
    expect(parseRetryAfter('Thu, 01 Jan 2026 00:00:05 GMT', now)).toBe(5000)
    expect(parseRetryAfter('Wed, 31 Dec 2025 00:00:00 GMT', now)).toBe(0)
  })

  it('ignores a missing or invalid value', () => {
    expect(parseRetryAfter(undefined, now)).toBeUndefined()
    expect(parseRetryAfter('soon', now)).toBeUndefined()
  })
})
