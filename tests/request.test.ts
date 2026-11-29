import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { Readable } from 'node:stream'
import { text } from 'node:stream/consumers'
import { afterEach, describe, expect, expectTypeOf, it } from 'vitest'
import { createNtlmConnection } from '../src/createConnection.js'
import { request } from '../src/methods/request.js'
import type {
  NtlmResponse,
  RequestAction,
  RequestOptions,
  Result,
} from '../src/types.js'
import {
  CHALLENGE_FLAGS,
  challengeMessage,
  startNtlmServer,
  type NtlmServer,
  type Respond,
} from './ntlm-server.js'
import { connectionOptions } from './test-utils.js'

const servers: NtlmServer[] = []
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()))
})

async function serve(
  respond?: Respond,
  options?: Parameters<typeof startNtlmServer>[1]
): Promise<NtlmServer> {
  const server = await startNtlmServer(respond, options)
  servers.push(server)
  return server
}

/** Waits until `condition` holds, polling briefly. */
async function until(condition: () => boolean): Promise<void> {
  for (let i = 0; i < 100 && !condition(); i++)
    await new Promise((resolve) => setTimeout(resolve, 10))
  expect(condition()).toBe(true)
}

const TARGET_INFO_FLAG = 0x00800000
const echo: Respond = (seen, response) => {
  response
    .writeHead(201, { 'Content-Type': 'text/plain', 'X-Seen': seen.url })
    .end(`${seen.method} ${seen.body.toString('utf8')}`)
}

describe('request', () => {
  describe('the handshake', () => {
    it('completes on one socket and resolves the response as text', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/items',
      })

      expect(result).toMatchObject({
        success: true,
        data: { status: 201, body: 'GET ' },
      })
      if (result.success) expect(result.data.headers['x-seen']).toBe('/items')
      expect(server.seen.map((r) => [r.ntlmType, r.url])).toEqual([
        [1, '/items'],
        [3, '/items'],
      ])
      expect(new Set(server.seen.map((r) => r.socket)).size).toBe(1)
    })

    it('works through the connection', async () => {
      const server = await serve(echo)
      const connection = createNtlmConnection(connectionOptions(server.url))
      const result = await connection.request({ path: 'items' })
      expect(result).toMatchObject({
        success: true,
        data: { status: 201, body: 'GET ' },
      })
      expect(server.seen.map((r) => [r.ntlmType, r.url])).toEqual([
        [1, '/items'],
        [3, '/items'],
      ])
    })

    it('resolves the bytes for responseType buffer', async () => {
      const server = await serve((_seen, response) =>
        response.writeHead(200).end(Buffer.from([0, 1, 255]))
      )
      const result = await request(connectionOptions(server.url))({
        path: '/',
        responseType: 'buffer',
      })
      expect(result.success && Buffer.from(result.data.body)).toEqual(
        Buffer.from([0, 1, 255])
      )
    })

    it('drops a caller Authorization, Connection and Host header', async () => {
      const server = await serve()
      await request(connectionOptions(server.url))({
        path: '/',
        headers: {
          Authorization: 'Basic eDp5',
          connection: 'close',
          Host: 'evil.example',
          'X-Test': 1,
        },
      })
      const [, type3] = server.seen
      expect(type3?.headers.authorization).toMatch(/^NTLM /)
      expect(type3?.headers.connection).toBe('keep-alive')
      for (const seen of server.seen)
        expect(seen.headers.host).toBe(new URL(server.url).host)
      expect(type3?.headers['x-test']).toBe('1')
    })
  })

  describe('bodies', () => {
    it.each([
      ['a string', 'hello'],
      ['a Uint8Array', new TextEncoder().encode('hello')],
    ])(
      'sends %s only with the type 3 leg, with Content-Length',
      async (_label, body) => {
        const server = await serve(echo)
        const result = await request(connectionOptions(server.url))({
          path: '/',
          method: 'POST',
          body,
        })

        expect(result).toMatchObject({
          success: true,
          data: { body: 'POST hello' },
        })
        const [type1, type3] = server.seen
        expect(type1).toMatchObject({ method: 'POST', ntlmType: 1 })
        expect(type1?.body).toHaveLength(0)
        expect(type3?.headers['content-length']).toBe('5')
      }
    )

    it('sends a Readable chunked, without Content-Length', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/',
        method: 'PUT',
        body: Readable.from(['hel', 'lo']),
      })

      expect(result).toMatchObject({
        success: true,
        data: { body: 'PUT hello' },
      })
      const type3 = server.seen[1]
      expect(type3?.headers['content-length']).toBeUndefined()
      expect(type3?.headers['transfer-encoding']).toBe('chunked')
    })
  })

  describe('a server that cannot do NTLMv2', () => {
    it('is PROTOCOL when it offers only another scheme', async () => {
      const server = await serve()
      const result = await request(connectionOptions(server.url))({
        path: '/basic-only',
      })
      expect(result).toMatchObject({ code: 'PROTOCOL', status: 401 })
    })

    it('is PROTOCOL for a malformed challenge', async () => {
      const server = await serve(undefined, { challenge: 'NTLM AAAA' })
      const result = await request(connectionOptions(server.url))({ path: '/' })
      expect(result).toMatchObject({ code: 'PROTOCOL' })
    })

    it('is PROTOCOL, never a downgrade, for an NTLMv1-only challenge', async () => {
      const v1 = challengeMessage({
        flags: CHALLENGE_FLAGS & ~TARGET_INFO_FLAG,
      })
      const server = await serve(undefined, {
        challenge: `NTLM ${v1.toString('base64')}`,
      })
      const result = await request(connectionOptions(server.url))({ path: '/' })
      expect(result).toMatchObject({ code: 'PROTOCOL' })
      expect(server.seen.map((r) => r.ntlmType)).toEqual([1])
    })
  })

  describe('a first leg that is not challenged', () => {
    it('resolves that response for a request without a body', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/open',
      })
      expect(result).toMatchObject({ success: true, data: { status: 201 } })
      expect(server.seen).toHaveLength(1)
    })

    it('is PROTOCOL for a request with a body, which is never sent', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/open',
        method: 'POST',
        body: 'secret payload',
      })
      expect(result).toMatchObject({ code: 'PROTOCOL', status: 201 })
      expect(server.seen).toHaveLength(1)
      expect(server.seen[0]?.body).toHaveLength(0)
    })

    it('hands over a stream for responseType stream', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/open',
        responseType: 'stream',
      })
      expect(result.success && result.data.body.readableObjectMode).toBe(false)
      expect(result.success && (await text(result.data.body))).toBe('GET ')
    })
  })

  describe('caller headers on the first leg', () => {
    it('reach the server when it answers without asking for NTLM', async () => {
      const server = await serve(echo)
      await request(connectionOptions(server.url))({
        path: '/open',
        headers: { Accept: 'application/json', Range: 'bytes=0-9' },
      })
      expect(server.seen[0]?.headers.accept).toBe('application/json')
      expect(server.seen[0]?.headers.range).toBe('bytes=0-9')
    })

    it('leave body headers off the body-less first leg', async () => {
      const server = await serve(echo)
      await request(connectionOptions(server.url))({
        path: '/',
        method: 'POST',
        headers: { Accept: 'text/plain', 'Content-Type': 'text/plain' },
        body: 'x',
      })
      const [type1, type3] = server.seen
      expect(type1?.headers.accept).toBe('text/plain')
      expect(type1?.headers['content-type']).toBeUndefined()
      expect(type3?.headers['content-type']).toBe('text/plain')
    })

    it('are not sent with a probe', async () => {
      const server = await serve(echo)
      await request(connectionOptions(server.url))({
        path: '/upload',
        headers: { 'X-Test': 'yes' },
        probePath: '/',
      })
      const [probe, type3] = server.seen
      expect(probe?.headers['x-test']).toBeUndefined()
      expect(type3?.headers['x-test']).toBe('yes')
    })
  })

  describe('probePath', () => {
    it('opens the handshake with a GET of the probe path', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/upload',
        method: 'POST',
        body: 'x',
        probePath: '/',
      })

      expect(result).toMatchObject({ success: true, data: { body: 'POST x' } })
      expect(server.seen.map((r) => [r.method, r.url, r.ntlmType])).toEqual([
        ['GET', '/', 1],
        ['POST', '/upload', 3],
      ])
    })

    it('sends the request unauthenticated, body included, when the probe is not challenged', async () => {
      const server = await serve(echo)
      const result = await request(connectionOptions(server.url))({
        path: '/upload',
        method: 'POST',
        body: 'x',
        probePath: '/open',
      })

      // /upload does want NTLM, so the unauthenticated request is refused.
      expect(result).toMatchObject({ code: 'AUTH', status: 401 })
      expect(server.seen.map((r) => [r.method, r.url, r.ntlmType])).toEqual([
        ['GET', '/open', 1],
        ['POST', '/upload', undefined],
      ])
      expect(server.seen[1]?.body.toString('utf8')).toBe('x')
    })
  })

  describe('refused calls', () => {
    it.each(['path', 'probePath'] as const)(
      'is INVALID_REQUEST for a %s on another origin, before any request',
      async (option) => {
        const server = await serve()
        const other = await serve()
        const call: RequestOptions =
          option === 'path'
            ? { path: `${other.url}/x` }
            : { path: '/', probePath: `${other.url}/x` }
        const result = await request(connectionOptions(server.url))(call)

        expect(result).toMatchObject({ code: 'INVALID_REQUEST' })
        expect(server.seen).toHaveLength(0)
        expect(other.seen).toHaveLength(0)
      }
    )

    it.each<[string, Partial<Record<keyof RequestOptions, unknown>>]>([
      ['an unknown responseType', { responseType: 'json' }],
      ['a method that is not a token', { method: 'GET /' }],
      ['headers that are not an object', { headers: 'x' }],
      ['a body of another type', { body: 42 }],
      ['a timeout of zero', { timeout: 0 }],
      ['a signal that is not an AbortSignal', { signal: {} }],
    ])('is INVALID_REQUEST for %s', async (_label, change) => {
      const server = await serve()
      const call = { path: '/', ...change } as RequestOptions
      const result = await request(connectionOptions(server.url))(call)
      expect(result).toMatchObject({ code: 'INVALID_REQUEST' })
      expect(server.seen).toHaveLength(0)
    })
  })

  describe('failures after the handshake', () => {
    it.each([401, 403])(
      'is AUTH for %i, with the body in details',
      async (status) => {
        const server = await serve((_seen, response) =>
          response.writeHead(status).end('denied')
        )
        const result = await request(connectionOptions(server.url))({
          path: '/',
        })
        expect(result).toMatchObject({
          code: 'AUTH',
          status,
          details: 'denied',
        })
      }
    )

    it('is HTTP for a 500, with details and Retry-After', async () => {
      const server = await serve((_seen, response) =>
        response.writeHead(500, { 'Retry-After': '1' }).end('broken')
      )
      const result = await request(connectionOptions(server.url))({ path: '/' })
      expect(result).toMatchObject({
        code: 'HTTP',
        status: 500,
        details: 'broken',
        retryAfterMs: 1000,
      })
    })

    it('is TIMEOUT when the server stalls past a per-call timeout', async () => {
      const server = await serve(() => {})
      const result = await request(connectionOptions(server.url))({
        path: '/',
        timeout: 50,
      })
      expect(result).toMatchObject({ code: 'TIMEOUT' })
    })

    it('is ABORTED for an aborted signal', async () => {
      const server = await serve()
      const result = await request(connectionOptions(server.url))({
        path: '/',
        signal: AbortSignal.abort(),
      })
      expect(result).toMatchObject({ code: 'ABORTED' })
    })
  })

  it('is NETWORK when nothing listens', async () => {
    const closed = http.createServer()
    await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', resolve))
    const { port } = closed.address() as AddressInfo
    await new Promise<void>((resolve) => closed.close(() => resolve()))
    const result = await request(
      connectionOptions(`http://127.0.0.1:${port}/`)
    )({ path: '/' })
    expect(result).toMatchObject({ code: 'NETWORK' })
  })

  it('is INVALID_REQUEST, not a rejection, for null options', async () => {
    const send = request(connectionOptions('http://127.0.0.1:1/'))
    await expect(
      send(null as unknown as RequestOptions)
    ).resolves.toMatchObject({ code: 'INVALID_REQUEST' })
  })

  describe('retry', () => {
    function flaky(): Respond {
      let calls = 0
      return (_seen, response) => {
        calls++
        response.writeHead(calls === 1 ? 503 : 200).end()
      }
    }
    const retry = { retry: { baseDelayMs: 1 } }

    it.each(['GET', 'HEAD'])('retries a %s answered 503', async (method) => {
      const server = await serve(flaky())
      const result = await request(connectionOptions(server.url, retry))({
        path: '/',
        method,
      })
      expect(result.success).toBe(true)
      expect(server.seen.map((r) => r.ntlmType)).toEqual([1, 3, 1, 3])
    })

    it('never retries a POST', async () => {
      const server = await serve(flaky())
      const result = await request(connectionOptions(server.url, retry))({
        path: '/',
        method: 'POST',
        body: 'x',
      })
      expect(result).toMatchObject({ code: 'HTTP', status: 503 })
      expect(server.seen.map((r) => r.ntlmType)).toEqual([1, 3])
    })

    it('never retries a GET with a Readable body', async () => {
      const server = await serve(flaky())
      const result = await request(connectionOptions(server.url, retry))({
        path: '/',
        body: Readable.from(['x']),
      })
      expect(result).toMatchObject({ code: 'HTTP', status: 503 })
      expect(server.seen.map((r) => r.ntlmType)).toEqual([1, 3])
      // Node doesn't chunk a GET body by default; the transport must.
      expect(server.seen[1]?.headers['transfer-encoding']).toBe('chunked')
      expect(server.seen[1]?.body.toString('utf8')).toBe('x')
    })
  })

  describe('responseType stream', () => {
    it('hands over a 2xx body, and closing it releases the socket', async () => {
      const server = await serve((_seen, response) =>
        response.writeHead(200).end('streamed body')
      )
      const result = await request(connectionOptions(server.url))({
        path: '/',
        responseType: 'stream',
      })

      expect(result.success).toBe(true)
      if (!result.success) return
      expect(result.data.body).toBeInstanceOf(Readable)
      expect(server.closed).toEqual([])
      expect(await text(result.data.body)).toBe('streamed body')
      await until(() => server.closed.includes(1))
    })

    it('releases the socket when the stream is destroyed early', async () => {
      const server = await serve((_seen, response) => {
        response.writeHead(200)
        response.write('first chunk')
        // Never ends: only destroying the stream can free the socket.
      })
      const result = await request(connectionOptions(server.url))({
        path: '/',
        responseType: 'stream',
      })
      expect(result.success).toBe(true)
      if (!result.success) return
      result.data.body.destroy()
      await until(() => server.closed.includes(1))
    })

    it('still buffers a non-2xx into an HTTP failure', async () => {
      const server = await serve((_seen, response) =>
        response.writeHead(500).end('oops')
      )
      const result = await request(connectionOptions(server.url))({
        path: '/',
        responseType: 'stream',
      })
      expect(result).toMatchObject({
        code: 'HTTP',
        status: 500,
        details: 'oops',
      })
    })
  })

  it('types the body by responseType', () => {
    // Type-checked by `pnpm lint`; never called.
    const check = (send: RequestAction, union: RequestOptions) => {
      expectTypeOf(send({ path: '/' })).resolves.toEqualTypeOf<
        Result<NtlmResponse<string>>
      >()
      expectTypeOf(
        send({ path: '/', responseType: 'text' })
      ).resolves.toEqualTypeOf<Result<NtlmResponse<string>>>()
      expectTypeOf(
        send({ path: '/', responseType: 'buffer' })
      ).resolves.toEqualTypeOf<Result<NtlmResponse<Uint8Array>>>()
      expectTypeOf(
        send({ path: '/', responseType: 'stream' })
      ).resolves.toEqualTypeOf<Result<NtlmResponse<Readable>>>()
      expectTypeOf(send(union)).resolves.toEqualTypeOf<
        Result<NtlmResponse<string | Uint8Array | Readable>>
      >()
    }
    expect(typeof check).toBe('function')
  })
})
