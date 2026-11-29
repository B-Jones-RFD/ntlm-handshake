/**
 * Type-checks the built package as a caller on the oldest supported TypeScript
 * would see it (pnpm run check:types-floor, after pnpm run build). Use every
 * export at least once, so each published declaration is checked.
 */
import {
  NtlmError,
  createConnectionContext,
  createNtlmConnection,
  isTransientFailure,
  request,
  testConnection,
  validateNtlmOptions,
  type ActionFactory,
  type ConnectionContext,
  type Failure,
  type FailureCode,
  type NtlmConnection,
  type NtlmConnectionOptions,
  type NtlmCredentials,
  type NtlmResponse,
  type RequestAction,
  type RequestOptions,
  type Result,
  type RetryOptions,
  type Success,
  type TestConnectionAction,
  type TestConnectionOptions,
} from '@b-jones-rfd/ntlm-handshake'
import {
  NtlmError as ProtocolError,
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
  type NtlmChallenge,
  type NtlmCredentials as ProtocolCredentials,
} from '@b-jones-rfd/ntlm-handshake/protocol'
import type { Readable } from 'node:stream'

const credentials: NtlmCredentials = {
  username: 'CONTOSO\\jsmith',
  password: 'secret',
  workstation: '',
}
const retry: RetryOptions = {
  retries: 1,
  retryOn: (failure: Failure, attempt: number) =>
    attempt < 2 && isTransientFailure(failure),
}
const options: NtlmConnectionOptions = {
  ...credentials,
  url: 'https://intranet.contoso.local/',
  timeout: 1000,
  agentOptions: { rejectUnauthorized: true },
  retry,
}

validateNtlmOptions(options)
const connection: NtlmConnection = createNtlmConnection(options)
const context: ConnectionContext = createConnectionContext(options)
const factory: ActionFactory<TestConnectionAction> = testConnection
const action: TestConnectionAction = factory(options, context)
const call: TestConnectionOptions = {
  timeout: 500,
  signal: AbortSignal.timeout(1000),
}

export async function check(): Promise<FailureCode | undefined> {
  const result: Result<void> = await connection.testConnection(call)
  if (result.success) {
    const ok: Success<void> = result
    return ok.success ? undefined : 'UNKNOWN'
  }
  await action()
  return result.code
}

const send: RequestAction = request(options, context)
// No responseType, so the text overload applies.
const get = {
  path: '_api/web',
  method: 'GET',
  headers: { Accept: 'application/json', 'X-Count': 1 },
  probePath: '/',
  timeout: 500,
  signal: AbortSignal.timeout(1000),
} satisfies RequestOptions

export async function fetchAll(): Promise<number> {
  const text: Result<NtlmResponse<string>> = await connection.request(get)
  const bytes: Result<NtlmResponse<Uint8Array>> = await connection.request({
    path: 'file.bin',
    responseType: 'buffer',
  })
  const stream: Result<NtlmResponse<Readable>> = await send({
    path: 'file.bin',
    method: 'POST',
    body: new Uint8Array([1]),
    responseType: 'stream',
  })
  const either: Result<NtlmResponse<string | Uint8Array | Readable>> =
    await send(get as RequestOptions)
  if (stream.success) stream.data.body.destroy()
  return [text, bytes, either].filter((r) => r.success).length
}

export function handshake(wwwAuthenticate: string | string[]): string {
  const account: ProtocolCredentials = credentials
  const type1: string = toAuthorizationHeader(createNegotiateMessage(account))
  const bytes: Uint8Array = extractNtlmChallenge(wwwAuthenticate)
  const challenge: NtlmChallenge = parseChallengeMessage(bytes)
  const flags: number = challenge.flags
  const name: string = challenge.targetName
  const info: Uint8Array = challenge.targetInfo
  const nonce: Uint8Array = challenge.serverChallenge
  const type3: Uint8Array = createAuthenticateMessage(challenge, account)
  return [type1, toAuthorizationHeader(type3), flags, name, info, nonce].join()
}

// The class from either entry is the same type.
export const sameError: NtlmError = new ProtocolError('x')

export const error: NtlmError = new NtlmError('no NTLM', { status: 401 })
export const status: number | undefined = error.status
