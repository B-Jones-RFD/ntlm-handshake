/**
 * Requests through a connection, against a SharePoint Server site. Run with
 * `node examples/request.ts` after `pnpm run build`, with NTLM_URL set to the
 * site (for example `https://sharepoint.contoso.local/sites/finance/`), and
 * NTLM_USERNAME and NTLM_PASSWORD.
 */
import { createWriteStream } from 'node:fs'
import { pipeline } from 'node:stream/promises'
import { createNtlmConnection, type Failure } from '@b-jones-rfd/ntlm-handshake'
import { env } from './env.ts'

const connection = createNtlmConnection({
  url: env('NTLM_URL'),
  username: env('NTLM_USERNAME'),
  password: env('NTLM_PASSWORD'),
  retry: {},
})

function report(failure: Failure): void {
  switch (failure.code) {
    case 'AUTH':
      console.error('Refused credentials or no access:', failure.status)
      break
    case 'HTTP':
      console.error('Server error', failure.status, failure.details)
      break
    case 'INVALID_REQUEST':
      console.error('Bad call, nothing was sent:', failure.error)
      break
    default:
      console.error(failure.code, failure.error)
  }
}

// A GET of JSON. The body is text; parsing it is the caller's choice.
// `_api/web` resolves under the site's path.
const web = await connection.request({
  path: '_api/web?$select=Title',
  headers: { Accept: 'application/json;odata=nometadata' },
})
if (web.success) {
  const { Title } = JSON.parse(web.data.body) as { Title: string }
  console.log('Site title:', Title)
} else report(web)

// A POST with a string body, sent only on the authenticated leg. SharePoint
// writes need a request digest, which comes from `_api/contextinfo`.
const info = await connection.request({
  path: '_api/contextinfo',
  method: 'POST',
  headers: { Accept: 'application/json;odata=nometadata' },
  body: '',
})
if (!info.success) {
  report(info)
  process.exit(1)
}
const digest = (JSON.parse(info.data.body) as { FormDigestValue: string })
  .FormDigestValue

const created = await connection.request({
  path: "_api/web/lists/GetByTitle('Tasks')/items",
  method: 'POST',
  headers: {
    Accept: 'application/json;odata=nometadata',
    'Content-Type': 'application/json;odata=nometadata',
    'X-RequestDigest': digest,
  },
  body: JSON.stringify({ Title: 'From ntlm-handshake' }),
})
if (created.success) console.log('Created item:', created.data.status)
else report(created)

// A download streamed to a file. The socket is released when the stream closes.
const file = await connection.request({
  path: "_api/web/GetFileByServerRelativeUrl('Shared Documents/report.pdf')/$value",
  responseType: 'stream',
})
if (file.success) {
  await pipeline(file.data.body, createWriteStream('report.pdf'))
  console.log('Saved report.pdf')
} else report(file)

// An endpoint that can't take a body-less probe of itself: open the handshake
// with a GET of the site's home page instead ('' resolves to the site URL).
const upload = await connection.request({
  path: "_api/web/GetFolderByServerRelativeUrl('Shared Documents')/Files/add(url='hello.txt',overwrite=true)",
  method: 'POST',
  headers: { 'X-RequestDigest': digest },
  body: 'Hello from ntlm-handshake',
  probePath: '',
})
if (upload.success) console.log('Uploaded hello.txt')
else report(upload)
