[![CI](https://github.com/B-Jones-RFD/ntlm-handshake/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/B-Jones-RFD/ntlm-handshake/actions/workflows/main.yml)
[![npm version](https://img.shields.io/npm/v/%40b-jones-rfd%2Fntlm-handshake?style=flat-square)](https://www.npmjs.com/package/@b-jones-rfd/ntlm-handshake)
[![npm unpacked size](https://img.shields.io/npm/unpacked-size/%40b-jones-rfd%2Fntlm-handshake?style=flat-square)](https://www.npmjs.com/package/@b-jones-rfd/ntlm-handshake)
[![node](https://img.shields.io/node/v/%40b-jones-rfd%2Fntlm-handshake?style=flat-square)](https://nodejs.org)
[![code style: prettier](https://img.shields.io/badge/code_style-prettier-ff69b4.svg?style=flat-square)](https://github.com/prettier/prettier)

# NTLM Handshake

NTLMv2-authenticated HTTP requests for Node.js, with no dependencies. A
connection is bound to one NTLM-protected host, typically an IIS site such as
SharePoint Server on-premises, and runs the NTLM handshake for each call on a
single socket with `node:http` and `node:https`. Every call returns a typed
`Result` instead of throwing.

## Requirements

- **Node.js 22.12 or later.** The package is ESM only; from 22.12, CommonJS projects can `require()` it too.
- **TypeScript (optional):** any release from the last two years.
- **A server that offers `WWW-Authenticate: NTLM` and negotiates NTLMv2** over HTTP/1.1 or HTTPS. Not supported: NTLMv1 and LM, Kerberos, SPNEGO `Negotiate`, servers that require a message integrity code (MIC), Extended Protection (channel binding) set to Required, and proxy authentication.
- Nothing else. There are no runtime dependencies.

## Installation

```sh
npm i @b-jones-rfd/ntlm-handshake
# or
pnpm add @b-jones-rfd/ntlm-handshake
# or
yarn add @b-jones-rfd/ntlm-handshake
```

## Quick start

```ts
import { createNtlmConnection } from '@b-jones-rfd/ntlm-handshake'

const connection = createNtlmConnection({
  url: 'https://sharepoint.contoso.local/sites/finance/',
  username: 'CONTOSO\\jsmith',
  password: process.env.NTLM_PASSWORD!,
})

const ok = await connection.testConnection()
if (!ok.success) throw new Error(ok.error)

const res = await connection.request({
  path: '_api/web?$select=Title',
  headers: { Accept: 'application/json;odata=nometadata' },
})
if (res.success) console.log(JSON.parse(res.data.body))
else console.error(res.code, res.error)
```

More examples: [`examples/basic.ts`](examples/basic.ts) checks the
credentials, [`examples/request.ts`](examples/request.ts) reads, writes and
streams a download, and [`examples/protocol.ts`](examples/protocol.ts) runs
the handshake by hand.

## Usage

### Connection

`createNtlmConnection(options)` binds every action to one host. It performs
no network I/O: credentials are captured and used on each call, and only
ever sent to the origin of `url`. It throws a `TypeError` naming the option
for malformed options, so a misconfiguration fails at startup.

| Option         | Type                 | Required | Default                    | Description                                                                                          |
| -------------- | -------------------- | -------- | -------------------------- | ---------------------------------------------------------------------------------------------------- |
| `url`          | `string`             | Yes      |                            | The `http:` or `https:` URL to connect to. Must not carry user info.                                 |
| `username`     | `string`             | Yes      |                            | Account name. `DOMAIN\user` and `user@domain` are split into user and domain.                        |
| `password`     | `string`             | Yes      |                            | The account's password. Read it from the environment.                                                |
| `domain`       | `string`             | No       | From `username`, else `''` | NTLM (NetBIOS) domain. Wins over a domain in `username`.                                             |
| `workstation`  | `string`             | No       | `''`                       | Workstation name sent in the handshake. Empty sends none.                                            |
| `timeout`      | `number`             | No       | `30000`                    | Socket inactivity timeout for each leg, in milliseconds.                                             |
| `agentOptions` | `https.AgentOptions` | No       |                            | TLS and socket options for the per-call agent, such as `ca`. `keepAlive` and `maxSockets` are fixed. |
| `retry`        | `RetryOptions`       | No       | Off                        | Retry transient failures on reads. See below.                                                        |

### Standalone actions

Each action is also exported as a factory taking the same options, plus an
optional context from `createConnectionContext(options)`:

```ts
import { request, testConnection } from '@b-jones-rfd/ntlm-handshake'

const check = testConnection(options)
const send = request(options)
const result = await check({ timeout: 5000 })
const lists = await send({ path: '_api/web/lists' })
```

### Results

Every action resolves to `Result<T>`: `{ success: true, data }` or a
`Failure` `{ success: false, error, code, status?, details?, retryAfterMs? }`.
Branch on `code`, never on the `error` text.

| `code`            | Meaning                                                                                                                                           |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HTTP`            | The server answered with a non-2xx status other than 401/403. See `status`, and `details` for the body.                                           |
| `AUTH`            | 401 or 403 after the handshake: the server refused the credentials, or the account lacks access.                                                  |
| `PROTOCOL`        | The server can't do NTLMv2: it offered no NTLM, sent a malformed challenge, offered only NTLMv1, or didn't ask for NTLM on a request with a body. |
| `INVALID_REQUEST` | The call was refused before anything was sent: its `path` is on another origin or carries user info, or a per-call option is malformed.           |
| `TIMEOUT`         | The socket was idle longer than `timeout`.                                                                                                        |
| `ABORTED`         | The call was cancelled through `signal`.                                                                                                          |
| `NETWORK`         | DNS, connection or TLS failure before a response arrived.                                                                                         |
| `PARSE`           | The server answered 2xx, but the body was not in the expected shape.                                                                              |
| `UNKNOWN`         | Anything else.                                                                                                                                    |

### Retrying transient failures

Retry is off unless `retry` is set; `{}` turns on the defaults (`retries: 2`,
`baseDelayMs: 200`, `maxDelayMs: 5000`). Only reads are retried, with
exponential backoff and full jitter, honouring `Retry-After`. The default
predicate, `isTransientFailure`, retries `NETWORK`, `TIMEOUT` and HTTP 429,
502, 503 and 504; pass `retryOn` to choose your own. A call whose body is a `Readable` is never
retried, since a stream can be sent only once.

### Requests

`connection.request(options)` sends one request and runs the whole NTLM
handshake for it on one socket.

| Option         | Type                               | Default                     | Description                                                                                                                                                  |
| -------------- | ---------------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `path`         | `string`                           |                             | Required. Resolved against `url` (see below).                                                                                                                |
| `method`       | `string`                           | `'GET'`                     | The HTTP method.                                                                                                                                             |
| `headers`      | `Record<string, string \| number>` |                             | Request headers. `Authorization`, `Connection` and `Host` are managed by the connection and dropped.                                                         |
| `body`         | `string \| Uint8Array \| Readable` |                             | Sent only on the authenticated leg. A `Readable` goes out chunked unless you set `Content-Length`; if the call fails before it is sent, destroy it yourself. |
| `responseType` | `'text' \| 'buffer' \| 'stream'`   | `'text'`                    | How a 2xx body is returned.                                                                                                                                  |
| `probePath`    | `string`                           |                             | Opens the handshake with a `GET` of this path instead. Resolved as `path` is.                                                                                |
| `timeout`      | `number`                           | `timeout` of the connection | Socket inactivity timeout for this call, in milliseconds.                                                                                                    |
| `signal`       | `AbortSignal`                      |                             | Cancels the call.                                                                                                                                            |

**Where it goes.** `path` resolves against the connection's `url` by URL
rules. With `url` set to `https://sharepoint.contoso.local/sites/finance/`:

- `_api/web` gives `https://sharepoint.contoso.local/sites/finance/_api/web`;
- `/_api/web` gives `https://sharepoint.contoso.local/_api/web`;
- an absolute URL is used as is.

The result must be on `url`'s origin. Anything else, including a URL with
user info, is an `INVALID_REQUEST` failure, and nothing is sent.

**The response.** `data` is `{ status, headers, body }`, and `body` follows
`responseType`: a `string`, a `Uint8Array` (a `Buffer` at runtime), or a
`Readable`. A streamed body holds the socket until the stream closes, so
read it to the end or destroy it. The connection's `timeout` and the call's
`signal` still apply while it is read: a stall longer than `timeout`, or an
abort, destroys the stream with an error, so attach an `'error'` listener
(`pipeline` does). When the server answered without asking for NTLM, the body
was already read in full, and the stream replays it from memory. A non-2xx answer is always a failure:
`AUTH` for 401 and 403, `HTTP` otherwise, with the body as text in
`details`.

**The handshake.** The first leg sends the request's method and URL with no
body; the body goes only with the authenticated leg. If the server answers
that first leg without asking for NTLM:

- a request without a body takes that answer as its result (the server
  allows anonymous access);
- a request with a body fails with `PROTOCOL`, and the body is never sent.

Use `probePath` when the request's own URL can't take a body-less first leg:
the handshake opens with a `GET` of `probePath`, and the request follows on
the same socket. If the probe isn't challenged, the request is sent without
authentication.

**Retry.** With the connection's `retry` set, `GET` and `HEAD` are retried on
transient failures. Other methods, and a call with a `Readable` body, are
sent once.

### Protocol layer (`./protocol`)

`@b-jones-rfd/ntlm-handshake/protocol` exports the NTLMv2 messages on their
own, for a caller with its own HTTP transport. These are pure functions and,
unlike the connection, they throw `NtlmError` on malformed input. NTLM
authenticates the TCP connection, not the request, so all three legs must
use one keep-alive socket:

```ts
import {
  createAuthenticateMessage,
  createNegotiateMessage,
  extractNtlmChallenge,
  parseChallengeMessage,
  toAuthorizationHeader,
} from '@b-jones-rfd/ntlm-handshake/protocol'

const type1 = toAuthorizationHeader(createNegotiateMessage(credentials))
// Send it, and read the 401's WWW-Authenticate header, on one socket.
const challenge = parseChallengeMessage(extractNtlmChallenge(wwwAuthenticate))
const type3 = toAuthorizationHeader(
  createAuthenticateMessage(challenge, credentials)
)
// Send the real request with `Authorization: type3` on the same socket.
```

The credentials stay in your hands: you choose where the messages go.

## API

Full generated reference:
**[b-jones-rfd.github.io/ntlm-handshake](https://b-jones-rfd.github.io/ntlm-handshake/)**.

| Action           | Required options | `data`            |
| ---------------- | ---------------- | ----------------- |
| `request`        | `path`           | `NtlmResponse<T>` |
| `testConnection` | none             | `undefined`       |

`./protocol`:

| Function                    | Input                           | Returns         | Throws `NtlmError`                  |
| --------------------------- | ------------------------------- | --------------- | ----------------------------------- |
| `createNegotiateMessage`    | credentials                     | `Uint8Array`    | No                                  |
| `extractNtlmChallenge`      | the `WWW-Authenticate` value(s) | `Uint8Array`    | When it carries no NTLM challenge   |
| `parseChallengeMessage`     | the challenge bytes             | `NtlmChallenge` | When they are not a type 2 message  |
| `createAuthenticateMessage` | the challenge, credentials      | `Uint8Array`    | When the server offered only NTLMv1 |
| `toAuthorizationHeader`     | message bytes                   | `NTLM <base64>` | No                                  |

## Migrating to 1.0

There is nothing to change: 1.0 adds and removes nothing. It marks the API
as stable. From 1.0, releases follow SemVer strictly, and anything removed or
changed is first deprecated in a minor release that names the major removing
it.

## Contributing

This is a personal project maintained for my own work and is not accepting
contributions. Bug reports via
[issues](https://github.com/B-Jones-RFD/ntlm-handshake/issues) are welcome;
security problems go through [private reporting](SECURITY.md).

If you want to build it locally:

```sh
pnpm install
pnpm dev        # vitest in watch mode
pnpm run ci     # lint, test, build, package checks
pnpm run docs   # generate the API reference into docs/
```

## Versioning

[SemVer](https://semver.org/). See the [CHANGELOG](CHANGELOG.md) for release notes and breaking changes.

## License

[MIT](LICENSE)
