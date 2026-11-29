import http from 'node:http'
import https from 'node:https'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  createNtlmConnection,
  validateNtlmOptions,
} from '../src/createConnection.js'
import type { NtlmConnectionOptions } from '../src/types.js'
import { connectionOptions } from './test-utils.js'

const valid = connectionOptions('https://intranet.contoso.local/')

afterEach(() => {
  vi.restoreAllMocks()
})

describe('validateNtlmOptions', () => {
  it('accepts valid options', () => {
    expect(() =>
      validateNtlmOptions({
        ...valid,
        domain: 'CONTOSO',
        workstation: 'PC',
        timeout: 1000,
        agentOptions: {},
        retry: {},
      })
    ).not.toThrow()
  })

  it.each<
    [string, Partial<Record<keyof NtlmConnectionOptions, unknown>>, RegExp]
  >([
    ['url missing', { url: undefined }, /url must be a string/],
    [
      'url relative',
      { url: '/sites/x' },
      /url must be an absolute URL \(got '\/sites\/x'\)/,
    ],
    [
      'url ftp',
      { url: 'ftp://host/' },
      /url must use http: or https: \(got 'ftp:'\)/,
    ],
    [
      'url with user info',
      { url: 'https://u:p@host/' },
      /url must not contain user info/,
    ],
    ['username empty', { username: '' }, /username must be a non-empty string/],
    [
      'username a number',
      { username: 7 },
      /username must be a non-empty string \(got 7\)/,
    ],
    ['password empty', { password: '' }, /password must be a non-empty string/],
    ['domain a number', { domain: 1 }, /domain must be a string/],
    [
      'workstation a number',
      { workstation: 1 },
      /workstation must be a string/,
    ],
    ['timeout zero', { timeout: 0 }, /timeout must be a positive integer/],
    [
      'timeout fractional',
      { timeout: 1.5 },
      /timeout must be a positive integer/,
    ],
    [
      'agentOptions null',
      { agentOptions: null },
      /agentOptions must be an object/,
    ],
    ['retry an array', { retry: [] }, /retry must be an object/],
  ])('throws a TypeError naming the option: %s', (_label, change, message) => {
    const options = { ...valid, ...change } as NtlmConnectionOptions
    expect(() => validateNtlmOptions(options)).toThrow(TypeError)
    expect(() => validateNtlmOptions(options)).toThrow(message)
  })

  it('never echoes the password', () => {
    const options = {
      ...valid,
      password: 42,
    } as unknown as NtlmConnectionOptions
    expect(() => validateNtlmOptions(options)).toThrow(
      /^NtlmConnectionOptions\.password must be a non-empty string$/
    )
  })
})

describe('createNtlmConnection', () => {
  it('validates its options', () => {
    expect(() => createNtlmConnection({ ...valid, url: 'nope' })).toThrow(
      TypeError
    )
  })

  it('performs no network I/O', () => {
    const httpRequest = vi.spyOn(http, 'request')
    const httpsRequest = vi.spyOn(https, 'request')
    const connection = createNtlmConnection(valid)
    expect(typeof connection.testConnection).toBe('function')
    expect(typeof connection.request).toBe('function')
    expect(httpRequest).not.toHaveBeenCalled()
    expect(httpsRequest).not.toHaveBeenCalled()
  })
})
