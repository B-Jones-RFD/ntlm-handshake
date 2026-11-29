import { InvalidRequestError } from './errors.js'

/**
 * Resolves a request's `path` against the connection's URL by URL rules, and
 * refuses a result that would take the credentials anywhere else: another
 * host, port or scheme (including a protocol-relative `//host/…`), or a URL
 * with user info, which Node would send as Basic credentials. Internal.
 *
 * @param base The connection's `url`.
 * @param path The path or absolute URL to resolve.
 * @param name The option's name, for the error message.
 * @throws {InvalidRequestError} When the path is not a string, doesn't
 *   resolve, or resolves off the connection's origin.
 */
export function resolveRequestUrl(
  base: URL,
  path: unknown,
  name = 'path'
): URL {
  if (typeof path !== 'string')
    throw new InvalidRequestError(`'${name}' must be a string`)
  let url: URL
  try {
    url = new URL(path, base)
  } catch {
    throw new InvalidRequestError(`'${name}' does not resolve to a URL`)
  }
  if (url.username !== '' || url.password !== '')
    throw new InvalidRequestError(`'${name}' must not contain user info`)
  if (url.origin !== base.origin)
    throw new InvalidRequestError(
      `'${name}' resolves to ${url.origin}, but the connection only sends credentials to ${base.origin}`
    )
  return url
}
