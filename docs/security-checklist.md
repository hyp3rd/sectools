# Security Checklist

This checklist is a quick reference for teams using sectools in production.

## File I/O

- Set `WithAllowedRoots` and avoid `WithAllowAbsolute(true)` unless you control the full path.
- Keep `WithAllowSymlinks(true)` disabled unless you must support symlinked paths.
- Use `WithReadMaxSize`/`WithWriteMaxSize` for any untrusted file input or stream.
- Use `WithReadDisallowPerms`/`WithDirDisallowPerms` to reject world-readable or group-writable files when appropriate.
- Use `WithWriteEnforceFileMode` to avoid umask weakening newly created file permissions.
- Use `WriteFromReader` for streaming data to prevent oversized writes.
- Prefer `CopyFile` with `WithCopyVerifyChecksum(true)` for sensitive copies.

## Sensitive Data

- Prefer `SecureBuffer` over raw byte slices for secrets.
- Call `Clear()` as soon as sensitive data is no longer needed.
- Avoid `UnsafeString()` for secrets (strings cannot be zeroized).
- Use `Lock()`/`Unlock()` on supported platforms for best-effort memory locking.

## Auth Tokens

- Require `iss`/`aud` checks for JWT verification and keep `WithJWTAllowedAlgorithms` tight.
- Use `WithJWTVerificationKeys` with `kid` for key rotation and enforce short expirations.
- Prefer PASETO v4 local/public helpers for new tokens and keep issuer/audience rules consistent.

## MFA

- Use `pkg/mfa` for TOTP/HOTP with drift handling and validated secrets.
- Pass the last accepted step to `TOTP.Verify` and the stored counter to `HOTP.Verify`, and store what they return
  before granting access. That is what makes a code single-use.
- Store the new step or counter with a compare-and-swap on the old value, so two requests cannot spend one code.
- Keep TOTP skew and HOTP look-ahead windows small; every extra step is another code a guess can match.
- Rate limit OTP and backup code verification per account with a `RateLimiter`, and lock after repeated failures.
- Treat every non-nil error from a verification as a denial, and show users one message for all rejected codes.
- Encrypt MFA secrets at rest; never log secrets, `Key.URL()` output, QR images or backup codes.
- Store only hashed backup codes, and delete the matched hash atomically when a code is used.

## Random Tokens

- Use `pkg/tokens` to generate API keys or reset tokens with sufficient entropy.
- Set a max token length and reject tokens containing whitespace.

## Encoding

- Use `pkg/encoding` for base64/hex decoding with length caps.
- Keep JSON decoding strict and set `WithJSONMaxBytes` for untrusted payloads.

## Parsing Limits

- Use `pkg/limits` for size-bounded JSON/YAML/XML parsing.
- Enforce conservative max byte limits for untrusted payloads.

## Secrets

- Redact structured logs with `pkg/secrets` before writing sensitive fields.
- Scan config dumps with `SecretDetector` to catch leaked tokens.

## TLS

- Use `pkg/tlsconfig` to enforce TLS 1.2+ and strong cipher suites.
- Enable mTLS with `WithClientAuth` and `WithClientCAs` when needed.
- Consider `WithPostQuantumKeyExchange` to enable hybrid post-quantum key exchange.

## Passwords

- Use Argon2id presets unless you need bcrypt compatibility.
- Rehash stored passwords when `needsRehash` is true.
- Enforce bcrypt's 72-byte limit to avoid silent truncation.

## Input Validation

- Use `pkg/validate` for email/URL parsing instead of ad-hoc regexes.
- Enable DNS verification only when you can tolerate network lookups and timeouts.
- Keep URL schemes restricted and avoid enabling private IPs unless required.

## Sanitization

- Use `pkg/sanitize` for HTML/Markdown sanitization instead of ad-hoc escaping.
- Prefer parameterized SQL queries; use `SQLSanitizer` only for identifiers or literals when needed.
- Use `SQLInjectionDetector` as a heuristic guard for untrusted input before query composition.
- Use `NoSQLInjectionDetector` to flag operator injection in untrusted JSON-like input.

## Cleanup

- Use `Remove`/`RemoveAll` to enforce root scoping.
- When deleting sensitive files, configure `WithRemoveWipe(true)` for best-effort overwrite before delete.

## CI and Dependency Hygiene

- Run `make sec` regularly (`govulncheck`, `gosec`, and secret scanning).
- Keep dependencies up to date and review Dependabot PRs promptly.
