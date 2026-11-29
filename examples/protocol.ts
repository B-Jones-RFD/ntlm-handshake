/**
 * The handshake by hand, with the `./protocol` subpath and `node:http`. Use
 * the connection instead unless you need your own transport. Run with
 * `node examples/protocol.ts` after `pnpm run build`, with NTLM_URL,
 * NTLM_USERNAME and NTLM_PASSWORD set.
 */
import http from 'node:http'
import https from 'node:https'
import {
  NtlmError,
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
} from '@b-jones-rfd/ntlm-handshake/protocol'
import { env } from './env.ts'

const url = new URL(env('NTLM_URL'))
const credentials = {
  username: env('NTLM_USERNAME'),
  password: env('NTLM_PASSWORD'),
}

// NTLM authenticates the connection, so every leg must use the same socket:
// a keep-alive agent with one socket.
const agent =
  url.protocol === 'http:'
    ? new http.Agent({ keepAlive: true, maxSockets: 1 })
    : new https.Agent({ keepAlive: true, maxSockets: 1 })
const client = url.protocol === 'http:' ? http : https

type Answer = {
  status: number
  headers: http.IncomingHttpHeaders
  body: string
}

function send(authorization: string): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = client.request(
      url,
      { headers: { Authorization: authorization }, agent },
      (res) => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', (chunk: string) => (body += chunk))
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body })
        )
      }
    )
    req.on('error', reject)
    req.end()
  })
}

try {
  const type1 = toAuthorizationHeader(createNegotiateMessage(credentials))
  const first = await send(type1)
  if (first.status !== 401) {
    console.log('No NTLM needed:', first.status)
  } else {
    const challenge = parseChallengeMessage(
      extractNtlmChallenge(first.headers['www-authenticate'] ?? '')
    )
    console.log('Challenged by', challenge.targetName)
    const type3 = toAuthorizationHeader(
      createAuthenticateMessage(challenge, credentials)
    )
    const answer = await send(type3)
    console.log('Authenticated request:', answer.status)
  }
} catch (error) {
  if (error instanceof NtlmError) console.error('Not NTLMv2:', error.message)
  else throw error
} finally {
  agent.destroy()
}
