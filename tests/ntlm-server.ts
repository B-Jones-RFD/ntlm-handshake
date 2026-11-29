/**
 * An in-process server that speaks the NTLM handshake, for tests. It answers
 * a type 1 message with a 401 and a challenge, and hands each request that
 * carries a type 3 message to `respond`. It does not check the type 3
 * responses: the MS-NLMP vectors in messages.test.ts do that.
 *
 * Routes: `/basic-only` offers only Basic, and `/open` never challenges.
 */
import http from 'node:http'
import type { AddressInfo } from 'node:net'

// The MS-NLMP sample values (sections 4.2.1 and 4.2.4) the NTLMv2 vectors are computed from.
export const SERVER_CHALLENGE = Buffer.from('0123456789abcdef', 'hex')
export const CLIENT_CHALLENGE = Buffer.from('aaaaaaaaaaaaaaaa', 'hex')
// MsvAvNbDomainName "Domain", MsvAvNbComputerName "Server", MsvAvEOL.
export const TARGET_INFO = Buffer.concat([
  Buffer.from([0x02, 0x00, 0x0c, 0x00]),
  Buffer.from('Domain', 'utf16le'),
  Buffer.from([0x01, 0x00, 0x0c, 0x00]),
  Buffer.from('Server', 'utf16le'),
  Buffer.alloc(4),
])
// The flags a Windows server sends: Unicode, NTLM, extended session security,
// target info, version, 128- and 56-bit keys.
export const CHALLENGE_FLAGS = 0xe2898235
const TARGET_INFO_FLAG = 0x00800000
const VERSION_FLAG = 0x02000000

/**
 * A CHALLENGE_MESSAGE built the way a Windows server builds one. A VERSION
 * block (Windows Server 2016) is included when `flags` carries the version
 * flag, as with the default flags.
 */
export function challengeMessage(
  options: { flags?: number; targetInfo?: Buffer } = {}
): Buffer {
  const flags = options.flags ?? CHALLENGE_FLAGS
  const unicode = (flags & 0x1) !== 0
  const targetName = Buffer.from('Server', unicode ? 'utf16le' : 'ascii')
  const targetInfo =
    options.targetInfo ??
    ((flags & TARGET_INFO_FLAG) !== 0 ? TARGET_INFO : Buffer.alloc(0))
  const header = (flags & VERSION_FLAG) !== 0 ? 56 : 48
  const message = Buffer.alloc(header + targetName.length + targetInfo.length)
  Buffer.from('NTLMSSP\0', 'ascii').copy(message, 0)
  message.writeUInt32LE(2, 8)
  message.writeUInt16LE(targetName.length, 12)
  message.writeUInt16LE(targetName.length, 14)
  message.writeUInt32LE(header, 16)
  message.writeUInt32LE(flags >>> 0, 20)
  SERVER_CHALLENGE.copy(message, 24)
  message.writeUInt16LE(targetInfo.length, 40)
  message.writeUInt16LE(targetInfo.length, 42)
  message.writeUInt32LE(header + targetName.length, 44)
  if (header === 56)
    Buffer.from([10, 0, 0x39, 0x38, 0, 0, 0, 0x0f]).copy(message, 48)
  targetName.copy(message, header)
  targetInfo.copy(message, header + targetName.length)
  return message
}

/** A request as the server saw it. */
export type SeenRequest = {
  method: string
  url: string
  headers: http.IncomingHttpHeaders
  body: Buffer
  /** Which connection it arrived on, counted from 1. */
  socket: number
  /** The NTLM message type in `Authorization`, or `undefined` for none. */
  ntlmType: number | undefined
}

export type NtlmServer = {
  /** `http://127.0.0.1:<port>` */
  url: string
  /** Every request received, the handshake's included. */
  seen: SeenRequest[]
  /** The number of each connection that has closed, in the order they closed. */
  closed: number[]
  close(): Promise<void>
}

export type Respond = (
  request: SeenRequest,
  response: http.ServerResponse
) => void

export type NtlmServerOptions = {
  /** The `WWW-Authenticate` value answering a type 1 message. @defaultValue `NTLM <challengeMessage()>` */
  challenge?: string
  /** Serve every request without asking for NTLM. */
  anonymous?: boolean
}

function ntlmType(authorization: string | undefined): number | undefined {
  if (!authorization?.startsWith('NTLM ')) return undefined
  const message = Buffer.from(authorization.slice(5), 'base64')
  if (
    message.length < 12 ||
    message.subarray(0, 8).toString('ascii') !== 'NTLMSSP\0'
  )
    return undefined
  return message.readUInt32LE(8)
}

const ok: Respond = (_request, response) => {
  response
    .writeHead(200, { 'Content-Type': 'application/json' })
    .end('{"hello":"world"}')
}

export async function startNtlmServer(
  respond: Respond = ok,
  options: NtlmServerOptions = {}
): Promise<NtlmServer> {
  const challenge =
    options.challenge ?? `NTLM ${challengeMessage().toString('base64')}`
  const seen: SeenRequest[] = []
  const closed: number[] = []
  const sockets = new Map<unknown, number>()

  const server = http.createServer((incoming, response) => {
    const chunks: Buffer[] = []
    incoming.on('data', (chunk: Buffer) => chunks.push(chunk))
    incoming.on('end', () => {
      const request: SeenRequest = {
        method: incoming.method ?? '',
        url: incoming.url ?? '',
        headers: incoming.headers,
        body: Buffer.concat(chunks),
        socket: sockets.get(incoming.socket) ?? 0,
        ntlmType: ntlmType(incoming.headers.authorization),
      }
      seen.push(request)

      if (request.url === '/basic-only') {
        response.writeHead(401, { 'WWW-Authenticate': 'Basic realm="x"' }).end()
      } else if (request.url === '/open' || options.anonymous) {
        respond(request, response)
      } else if (request.ntlmType === undefined) {
        response.writeHead(401, { 'WWW-Authenticate': 'NTLM' }).end()
      } else if (request.ntlmType === 1) {
        response.writeHead(401, { 'WWW-Authenticate': challenge }).end()
      } else if (request.ntlmType === 3) {
        respond(request, response)
      } else {
        response.writeHead(400).end()
      }
    })
  })
  // Number each connection as it opens, and note when it closes.
  server.on('connection', (socket) => {
    const number = sockets.size + 1
    sockets.set(socket, number)
    socket.once('close', () => closed.push(number))
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo

  return {
    url: `http://127.0.0.1:${port}`,
    seen,
    closed,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections()
        server.close((error) => (error ? reject(error) : resolve()))
      }),
  }
}
