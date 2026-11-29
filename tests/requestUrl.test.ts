import { describe, expect, it } from 'vitest'
import { InvalidRequestError } from '../src/errors.js'
import { resolveRequestUrl } from '../src/requestUrl.js'

const base = new URL('https://sharepoint.contoso.local/sites/finance/')

describe('resolveRequestUrl', () => {
  it.each([
    ['_api/web', 'https://sharepoint.contoso.local/sites/finance/_api/web'],
    ['/_api/web', 'https://sharepoint.contoso.local/_api/web'],
    [
      'https://sharepoint.contoso.local/sites/hr/',
      'https://sharepoint.contoso.local/sites/hr/',
    ],
    ['', 'https://sharepoint.contoso.local/sites/finance/'],
    ['?$top=5', 'https://sharepoint.contoso.local/sites/finance/?$top=5'],
  ])('resolves %j on the same origin', (path, expected) => {
    expect(resolveRequestUrl(base, path).href).toBe(expected)
  })

  it.each([
    ['another host', 'https://evil.example/'],
    ['another port', 'https://sharepoint.contoso.local:8443/'],
    ['another scheme', 'http://sharepoint.contoso.local/'],
    ['a protocol-relative URL', '//evil.example/x'],
  ])('refuses %s, naming the origins', (_label, path) => {
    expect(() => resolveRequestUrl(base, path)).toThrow(InvalidRequestError)
    expect(() => resolveRequestUrl(base, path)).toThrow(
      /only sends credentials to https:\/\/sharepoint\.contoso\.local$/
    )
  })

  it('refuses user info without echoing it', () => {
    const path = 'https://jsmith:secret@sharepoint.contoso.local/'
    expect(() => resolveRequestUrl(base, path)).toThrow(
      "'path' must not contain user info"
    )
    expect(() => resolveRequestUrl(base, path)).not.toThrow(/secret/)
  })

  it('refuses a path that is not a string, naming the option', () => {
    expect(() => resolveRequestUrl(base, 42, 'probePath')).toThrow(
      "'probePath' must be a string"
    )
  })
})
