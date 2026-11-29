# Security Policy

This package authenticates to servers with Windows account credentials on
your behalf, so security reports are taken seriously.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |
| 0.x     | No        |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Use GitHub's private vulnerability reporting:
<https://github.com/B-Jones-RFD/ntlm-handshake/security/advisories/new>.

Include what you found, how to reproduce it, and the version affected. You
should hear back within a week. If the report is confirmed, a fix will be
released as a patch and a GitHub Security Advisory published once it is
available.

## Scope notes

- Credentials are held in memory, in the connection's closures, for the
  lifetime of a connection, and sent only to the origin of its `url`. A URL
  carrying user info is refused, so Node never sends it as Basic credentials.
- A request `path` or `probePath` that resolves to any other origin, or
  carries user info, is refused before any request is made. A caller's
  `Host` header is dropped, so every leg names the connection's own origin.
- The `./protocol` functions only build and parse messages. A caller using
  them holds its own credentials and chooses where the messages go.
- The password never goes on the wire: only NTLMv2 responses derived from it
  are sent. NTLMv1 and LM are not implemented, and a server that offers only
  NTLMv1 is refused rather than downgraded to.
- TLS verification is on by default. `agentOptions` adjusts it per connection
  (for example a private CA) without disabling it process-wide.
- Nothing is logged. `Failure.error` and the `TypeError` from option
  validation never contain the password.
- Not implemented: message integrity (MIC), channel binding (Extended
  Protection), signing and sealing. Use HTTPS so the handshake and the
  traffic it authenticates are encrypted.
