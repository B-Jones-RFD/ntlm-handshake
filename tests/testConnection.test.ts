import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { createNtlmConnection } from '../src/createConnection.js'
import { testConnection } from '../src/methods/testConnection.js'
import {
  CHALLENGE_FLAGS,
  challengeMessage,
  startNtlmServer,
  type NtlmServer,
} from './ntlm-server.js'
import type { TestConnectionOptions } from '../src/types.js'
import { connectionOptions, decodeHeader } from './test-utils.js'

let server: NtlmServer | undefined
afterEach(async () => {
  await server?.close()
  server = undefined
})

const TARGET_INFO_FLAG = 0x00800000

describe('testConnection', () => {
  it('completes the handshake on one socket and succeeds', async () => {
    server = await startNtlmServer()
    const result = await createNtlmConnection(
      connectionOptions(server.url)
    ).testConnection()

    expect(result).toEqual({ success: true, data: undefined })
    expect(server.seen.map((r) => r.ntlmType)).toEqual([1, 3])
    expect(server.seen.map((r) => r.method)).toEqual(['GET', 'GET'])
    expect(new Set(server.seen.map((r) => r.socket)).size).toBe(1)
  })

  it('sends no workstation by default', async () => {
    server = await startNtlmServer()
    await testConnection(connectionOptions(server.url))()
    const type1 = decodeHeader(server.seen[0]!.headers.authorization)
    expect(type1.readUInt32LE(12) & 0x00002000).toBe(0)
    expect(type1.readUInt16LE(24)).toBe(0)
  })

  it('is an AUTH failure when the server refuses the type 3 message', async () => {
    server = await startNtlmServer((_request, response) => {
      response.writeHead(401).end('Access denied')
    })
    const result = await testConnection(connectionOptions(server.url))()
    expect(result).toMatchObject({
      success: false,
      code: 'AUTH',
      status: 401,
      details: 'Access denied',
    })
  })

  it('is an HTTP failure for another non-2xx status', async () => {
    server = await startNtlmServer((_request, response) => {
      response.writeHead(500).end()
    })
    const result = await testConnection(connectionOptions(server.url))()
    expect(result).toMatchObject({ code: 'HTTP', status: 500 })
  })

  it('is a PROTOCOL failure when the server offers only another scheme', async () => {
    server = await startNtlmServer()
    const result = await testConnection(
      connectionOptions(`${server.url}/basic-only`)
    )()
    expect(result).toMatchObject({ code: 'PROTOCOL', status: 401 })
  })

  it('is a PROTOCOL failure for a malformed challenge', async () => {
    server = await startNtlmServer(undefined, { challenge: 'NTLM AAAA' })
    const result = await testConnection(connectionOptions(server.url))()
    expect(result).toMatchObject({ code: 'PROTOCOL', status: 401 })
  })

  it('is a PROTOCOL failure, not a downgrade, for an NTLMv1-only server', async () => {
    const v1 = challengeMessage({ flags: CHALLENGE_FLAGS & ~TARGET_INFO_FLAG })
    server = await startNtlmServer(undefined, {
      challenge: `NTLM ${v1.toString('base64')}`,
    })
    const result = await testConnection(connectionOptions(server.url))()
    expect(result).toMatchObject({ code: 'PROTOCOL' })
    expect(server.seen.map((r) => r.ntlmType)).toEqual([1])
  })

  it('succeeds against a server that does not ask for NTLM', async () => {
    server = await startNtlmServer()
    const result = await testConnection(
      connectionOptions(`${server.url}/open`)
    )()
    expect(result.success).toBe(true)
    expect(server.seen).toHaveLength(1)
  })

  it('is a TIMEOUT failure when the server stalls', async () => {
    server = await startNtlmServer(() => {})
    const result = await testConnection(
      connectionOptions(server.url, { timeout: 50 })
    )()
    expect(result).toMatchObject({ code: 'TIMEOUT' })
  })

  it('is an ABORTED failure when the signal is aborted', async () => {
    server = await startNtlmServer()
    const result = await testConnection(connectionOptions(server.url))({
      signal: AbortSignal.abort(),
    })
    expect(result).toMatchObject({ code: 'ABORTED' })
  })

  it('is a NETWORK failure when nothing listens', async () => {
    const closed = http.createServer()
    await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve))
    const { port } = closed.address() as AddressInfo
    await new Promise<void>((resolve) => closed.close(() => resolve()))

    const result = await testConnection(
      connectionOptions(`http://127.0.0.1:${port}/`)
    )()
    expect(result).toMatchObject({ code: 'NETWORK' })
  })

  it.each<[string, unknown]>([
    ['a timeout of zero', { timeout: 0 }],
    ['a negative timeout', { timeout: -1 }],
    ['a signal that is not an AbortSignal', { signal: {} }],
  ])('is INVALID_REQUEST, not a rejection, for %s', async (_label, call) => {
    server = await startNtlmServer()
    const check = testConnection(connectionOptions(server.url))
    await expect(check(call as TestConnectionOptions)).resolves.toMatchObject({
      code: 'INVALID_REQUEST',
    })
    expect(server.seen).toHaveLength(0)
  })

  it('treats null options as none, rather than rejecting', async () => {
    server = await startNtlmServer()
    const check = testConnection(connectionOptions(server.url))
    await expect(
      check(null as unknown as TestConnectionOptions)
    ).resolves.toEqual({ success: true, data: undefined })
  })

  it('retries a transient failure when retry is on', async () => {
    let calls = 0
    server = await startNtlmServer((_request, response) => {
      calls++
      if (calls === 1) response.writeHead(503).end()
      else response.writeHead(200).end()
    })
    const result = await testConnection(
      connectionOptions(server.url, { retry: { baseDelayMs: 1 } })
    )()
    expect(result.success).toBe(true)
    expect(server.seen.map((r) => r.ntlmType)).toEqual([1, 3, 1, 3])
  })
})
