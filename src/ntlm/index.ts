// The request function every action calls, and the check that turns a
// non-2xx answer into an error the action converts.
import { HttpStatusError } from '../errors.js'
import type { TransportResponse } from './transport.js'

export { ntlmRequest } from './transport.js'
export type { TransportRequest, TransportResponse } from './transport.js'

/**
 * Throws {@link HttpStatusError} for a non-2xx response, carrying its body as
 * text. A streamed response is always 2xx, so it never reaches this check.
 */
export function assertOk(response: TransportResponse): void {
  if (response.status >= 200 && response.status <= 299) return
  throw new HttpStatusError(
    response.status,
    response.body.toString('utf8'),
    response.headers
  )
}
