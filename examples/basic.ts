/**
 * Usage examples. Not part of the published package. `pnpm lint` type-checks
 * them so they stay in step with the API, and each runs with
 * `node examples/<name>.ts` after `pnpm run build`. Import the package by name
 * (`@b-jones-rfd/ntlm-handshake`), as a caller would.
 *
 * Set NTLM_URL, NTLM_USERNAME (`DOMAIN\user`) and NTLM_PASSWORD first.
 *
 * This one checks the credentials. `request.ts` sends requests, and
 * `protocol.ts` runs the handshake by hand with the `./protocol` subpath.
 */
import { createNtlmConnection } from '@b-jones-rfd/ntlm-handshake'
import { env } from './env.ts'

const connection = createNtlmConnection({
  url: env('NTLM_URL'),
  username: env('NTLM_USERNAME'),
  password: env('NTLM_PASSWORD'),
  retry: {},
})

const result = await connection.testConnection({
  signal: AbortSignal.timeout(10_000),
})

if (result.success) {
  console.log('Authenticated')
} else if (result.code === 'AUTH') {
  console.error('The server refused the credentials:', result.error)
} else if (result.code === 'PROTOCOL') {
  console.error('The server cannot do NTLMv2:', result.error)
} else {
  console.error(result.code, result.error)
}
