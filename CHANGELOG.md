# @b-jones-rfd/ntlm-handshake

## 1.0.0

### Major Changes

- ba6de80: **1.0: the API is stable.** Nothing is added or removed, and no code changes.

  - **Breaking changes:** none. Upgrade from 0.1.0 by changing the version range.
  - **Stability:** from 1.0, anything removed or changed is first deprecated in a minor release that names the major removing it.
  - **`NtlmError` docs:** the summary now says the `./protocol` functions throw it, the actions never do, and one class is exported from both entry points.
  - **Support:** 1.x is supported; 0.x is not.

## 0.1.0

### Minor Changes

- First release: NTLMv2-authenticated HTTP requests for Node.js, with no dependencies.

  - **`createNtlmConnection(options)`** binds a connection to one NTLM host and account, validates its options at once (`validateNtlmOptions`), and performs no network I/O until a call is made.
  - **`request`** sends one request with the whole handshake on one socket. `path` resolves against the connection's `url` and must stay on its origin. Bodies go only with the authenticated leg, and `responseType` returns text, bytes or a stream. `probePath` opens the handshake elsewhere, and only `GET` and `HEAD` are retried.
  - **`testConnection`** proves the credentials work with one authenticated `GET`.
  - **Results:** every action resolves to a `Result` and never throws. `FailureCode` adds `PROTOCOL` (the server can't do NTLMv2) and `INVALID_REQUEST` (the call was refused before anything was sent) to the standard codes.
  - **Retry:** opt-in `retry` with exponential backoff, full jitter and `Retry-After`, using `isTransientFailure` by default.
  - **`@b-jones-rfd/ntlm-handshake/protocol`:** `createNegotiateMessage`, `extractNtlmChallenge`, `parseChallengeMessage`, `createAuthenticateMessage` and `toAuthorizationHeader`, for callers with their own transport. They throw `NtlmError` on malformed input.
  - **Security:** NTLMv2 only, with no downgrade to NTLMv1. Credentials go only to the connection's origin, and a URL with user info, a caller `Host` header or an off-origin path is refused or dropped.
  - **New exported types:** `NtlmConnection`, `NtlmConnectionOptions`, `NtlmCredentials`, `RequestOptions`, `RequestAction`, `NtlmResponse`, `TestConnectionOptions`, `TestConnectionAction`, `ActionFactory`, `ConnectionContext`, `RetryOptions`, `Result`, `Success`, `Failure`, `FailureCode` and, from `./protocol`, `NtlmChallenge`.
