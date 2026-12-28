# Usage

This document describes the public API and key behaviors of sectools. It is based on the current code in `pkg/` and
supporting implementations in `internal/`.

## Packages

- `pkg/io`: secure file read/write helpers.
- `pkg/auth`: JWT and PASETO helpers with strict validation.
- `pkg/mfa`: TOTP/HOTP verification, authenticator keys and backup codes.
- `pkg/password`: password hashing helpers.
- `pkg/validate`: email and URL validation helpers.
- `pkg/tokens`: random token generation and validation helpers.
- `pkg/encoding`: bounded encoding and decoding helpers.
- `pkg/limits`: size-bounded parsing helpers for common formats.
- `pkg/secrets`: redaction and secret detection helpers.
- `pkg/tlsconfig`: opinionated TLS configuration helpers.
- `pkg/sanitize`: HTML/Markdown sanitizers, SQL input guards, and filename sanitizers.
- `pkg/memory`: secure in-memory buffers.
- `pkg/converters`: safe numeric conversions.
- `internal/iosec`: implementation details; not part of the public API contract.

## pkg/io

### Client

```go
func New() *Client
func NewWithOptions(opts ...Option) (*Client, error)
```

`New` returns a client with defaults. `NewWithOptions` applies functional options and validates them. It returns an
error when options conflict or are invalid (for example: invalid permission masks, negative size limits, or base
directories not contained in allowed roots).

Common configuration options:

- `WithLogger(log)`
- `WithBaseDir(path)`
- `WithAllowedRoots(roots...)`
- `WithAllowAbsolute(bool)`
- `WithAllowSymlinks(bool)`
- `WithOwnerUID(uid)` / `WithOwnerGID(gid)`
- `WithReadMaxSize(bytes)`
- `WithReadAllowNonRegular(bool)`
- `WithReadDisallowPerms(mask)`
- `WithWriteMaxSize(bytes)`
- `WithWriteFileMode(mode)`
- `WithWriteCreateExclusive(bool)`
- `WithWriteDisableAtomic(bool)`
- `WithWriteDisableSync(bool)`
- `WithWriteSyncDir(bool)`
- `WithWriteEnforceFileMode(bool)`
- `WithDirMode(mode)`
- `WithDirEnforceMode(bool)`
- `WithDirDisallowPerms(mask)`
- `WithTempFileMode(mode)`
- `WithTempEnforceFileMode(bool)`
- `WithRemoveWipe(bool)`
- `WithCopyVerifyChecksum(bool)`

Example:

```go
import sectio "github.com/hyp3rd/sectools/pkg/iosec"

client, err := sectio.NewWithOptions(
 sectio.WithAllowAbsolute(true),
 sectio.WithReadMaxSize(10<<20),
)
if err != nil {
 panic(err)
}
```

### ReadFile

```go
func (c *Client) ReadFile(file string) ([]byte, error)
```

Behavior:

- Validates the path and enforces root scoping.
- Rejects empty paths and traversal segments (`..`).
- If the path is relative, it is resolved under `os.TempDir()` unless `WithBaseDir`/`WithAllowedRoots` are configured.
- Absolute paths are rejected by default; use `WithAllowAbsolute` to permit.
- Symlinks are rejected by default; use `WithAllowSymlinks` to permit.
- Non-regular files are rejected by default; use `WithReadAllowNonRegular(true)` to permit.
- Uses `os.OpenRoot` on the resolved root and `root.Open(relPath)` to scope file access to allowed roots when
  symlinks are disallowed.
- When `AllowSymlinks` is true, files are opened via resolved paths after symlink checks and may be subject to
  TOCTOU risks.
- When symlinks are allowed, paths that resolve outside the allowed root are rejected.
- Reads the file into a byte slice sized to the file, using `io.ReadFull`.
- Zeroes the buffer before returning an error on a read failure.
- Close errors are logged only when `log` is non-nil.

### OpenFile

```go
func (c *Client) OpenFile(file string) (*os.File, error)
```

Opens a file for streaming reads while enforcing the same path validation rules as `ReadFile`.

### ReadFileWithSecureBuffer

```go
func (c *Client) ReadFileWithSecureBuffer(filename string) (*memory.SecureBuffer, error)
```

Behavior:

- Calls `ReadFile` and then wraps the data in a `SecureBuffer`.
- The original byte slice is zeroed after the secure buffer is created.
- Call `SecureBuffer.Clear()` when the data is no longer needed.

### WriteFile

```go
func (c *Client) WriteFile(file string, data []byte) error
```

Behavior:

- Validates the path and enforces root scoping.
- Streams data to a temp file and atomically replaces the target by default.
- Uses `WithWriteMaxSize` to enforce max size; defaults to no limit.
- Uses `WithWriteCreateExclusive` to fail if the target exists.
- Uses `WithWriteDisableAtomic` to write directly (no temp file).
- Uses `WithWriteDisableSync` to skip fsync for higher throughput at the cost of durability.
- Uses `WithWriteSyncDir` to fsync the parent directory after creation/rename.
- Uses `WithWriteEnforceFileMode` to apply file mode after creation to override umask reductions.

### WriteFromReader

```go
func (c *Client) WriteFromReader(file string, reader io.Reader) error
```

Behavior:

- Validates the path and enforces the same root/symlink policies as `WriteFile`.
- Streams data from the reader with optional size limiting using `WithWriteMaxSize`.
- Uses atomic replace by default; direct writes are available with `WithWriteDisableAtomic`.

### ReadDir

```go
func (c *Client) ReadDir(path string) ([]os.DirEntry, error)
```

Behavior:

- Validates the directory path using the same root and symlink rules as file reads.
- Rejects non-directory paths.
- Applies `WithReadDisallowPerms` when set.

### MkdirAll

```go
func (c *Client) MkdirAll(path string) error
```

Creates a directory securely using the configured directory options.

### TempFile

```go
func (c *Client) TempFile(prefix string) (*os.File, error)
```

Creates a temp file securely using the configured temp file options.

### TempDir

```go
func (c *Client) TempDir(prefix string) (string, error)
```

Creates a temp directory securely using the configured directory options.

### Remove

```go
func (c *Client) Remove(path string) error
```

Removes a file or empty directory securely. Use `WithRemoveWipe(true)` to attempt a best-effort zero overwrite for
regular files before removal. `WithRemoveWipe` is ignored for `RemoveAll`.

### RemoveAll

```go
func (c *Client) RemoveAll(path string) error
```

### CopyFile

```go
func (c *Client) CopyFile(src string, dest string) error
```

Behavior:

- Uses the configured read/write options for source and destination.
- Use `WithCopyVerifyChecksum(true)` to verify source and destination checksums (SHA-256).

### Platform caveats

sectools relies on `os.OpenRoot`/`os.Root` to scope file operations to allowed roots. `os.Root` follows symlinks
but rejects those that resolve outside the root. It does not prevent crossing filesystem boundaries, bind mounts,
`/proc`-style special files, or access to Unix device files. On `GOOS=js`, `os.Root` is vulnerable to TOCTOU
symlink checks and cannot guarantee containment. See the Go `os.Root` docs for platform details.

Directory fsync behavior: when `WithWriteSyncDir(true)` is enabled and `WithWriteDisableSync(false)` is not set,
sectools attempts to fsync the parent directory for durability. Some platforms or filesystems do not support directory
fsync; in that case the operation returns `ErrSyncDirUnsupported`.

Ownership checks (`WithOwnerUID`/`WithOwnerGID`) are supported on Unix platforms. On other platforms they return
`ErrOwnershipUnsupported`.

## pkg/auth

### JWT

```go
func NewJWTSigner(opts ...JWTSignerOption) (*JWTSigner, error)
func NewJWTVerifier(opts ...JWTVerifierOption) (*JWTVerifier, error)
func (s *JWTSigner) Sign(claims jwt.Claims) (string, error)
func (v *JWTVerifier) Verify(token string, claims jwt.Claims) error
func (v *JWTVerifier) VerifyMap(token string) (jwt.MapClaims, error)
```

Behavior:

- Signing requires an `exp` claim by default; use `WithJWTSignerAllowMissingExpiration` to opt out.
- Verification requires allowed algorithms, issuer, and audience, and rejects the `none` algorithm.
- Use `WithJWTVerificationKeys` to enforce `kid`-based key lookup; `WithJWTRequireKeyID` forces `kid` even for single keys.
- `WithJWTClock` and `WithJWTLeeway` control time-based validation.

### PASETO v4

```go
func NewPasetoLocal(opts ...PasetoLocalOption) (*PasetoLocal, error)
func (p *PasetoLocal) Encrypt(token *paseto.Token) (string, error)
func (p *PasetoLocal) Decrypt(token string) (*paseto.Token, error)

func NewPasetoPublicSigner(opts ...PasetoPublicSignerOption) (*PasetoPublicSigner, error)
func (p *PasetoPublicSigner) Sign(token *paseto.Token) (string, error)
func NewPasetoPublicVerifier(opts ...PasetoPublicVerifierOption) (*PasetoPublicVerifier, error)
func (p *PasetoPublicVerifier) Verify(token string) (*paseto.Token, error)
```

Behavior:

- Local (symmetric) and public (asymmetric) v4 helpers with optional issuer/audience/subject rules.
- Expiration is required by default; use `WithPasetoLocalAllowMissingExpiration`, `WithPasetoPublicSignerAllowMissingExpiration`, or `WithPasetoPublicAllowMissingExpiration` to opt out.
- `WithPasetoLocalClock` and `WithPasetoPublicClock` control time-based validation.

## pkg/mfa

Second factors for sign-in: TOTP (RFC 6238), HOTP (RFC 4226), and single-use backup codes.

The package is stateless. It creates keys, computes codes and checks them; the application stores the secrets, the
last accepted time step or counter, and the hashes of unused backup codes. Every verification takes the stored state
as an argument and returns the state to store next. A `nil` error is the only sign of success.

### Keys and enrollment

```go
func GenerateTOTPKey(issuer, accountName string, opts ...TOTPKeyOption) (*Key, error)
func GenerateHOTPKey(issuer, accountName string, opts ...HOTPKeyOption) (*Key, error)
func ParseKeyURI(uri string) (*Key, error)

func (k Key) Type() KeyType // KeyTypeTOTP or KeyTypeHOTP
func (k Key) Issuer() string
func (k Key) AccountName() string
func (k Key) Secret() string
func (k Key) Algorithm() Algorithm
func (k Key) Digits() Digits
func (k Key) Period() time.Duration
func (k Key) Counter() uint64
func (k Key) URL() string
func (k Key) Image(width, height int) (image.Image, error)
func (k Key) TOTP(opts ...TOTPOption) (*TOTP, error)
func (k Key) HOTP(opts ...HOTPOption) (*HOTP, error)
```

Behavior:

- A `Key` is what an authenticator app needs: the secret, the code parameters, and the issuer and account names it
  displays.
- Defaults are a 20-byte secret, 6 digits, HMAC-SHA1 and, for TOTP, a 30s period. These are the only settings every
  authenticator app supports.
- Issuer and account name are required, are trimmed, and must not contain a colon or control characters.
- `URL()` returns an `otpauth://` URI with every parameter spelled out and names escaped correctly. HOTP URIs carry
  the `counter` parameter. `Image()` renders that URI as a QR code.
- `ParseKeyURI` reads URIs written by `URL()` and by other tools, in any parameter order. It rejects what the package
  cannot verify (unsupported type, algorithm, digits or period; secrets under 10 or over 64 bytes; repeated
  parameters). Its errors never quote the URI.
- `Key.TOTP()` and `Key.HOTP()` build a verifier with the key's own parameters, which is the simplest way to confirm
  an enrollment.
- `Secret()`, `URL()` and `Image()` expose the secret. `fmt` never prints it: the usual verbs print a redacted
  description, and neither a `Key` nor a verifier gives its secret away when a struct containing one is printed.
- `Image()` fills the picture almost to the edge. Show it on a light background with a margin around it.

Options:

- `WithTOTPKeyDigits` / `WithHOTPKeyDigits`: `DigitsSix` (default) or `DigitsEight`.
- `WithTOTPKeyAlgorithm` / `WithHOTPKeyAlgorithm`: `AlgorithmSHA1` (default), `AlgorithmSHA256`, `AlgorithmSHA512`.
  Several authenticator apps ignore this parameter and always use SHA-1.
- `WithTOTPKeyPeriod`: whole seconds from 15s to 5m (default 30s).
- `WithTOTPKeySecretSize` / `WithHOTPKeySecretSize`: 10 to 64 bytes (default 20).

Example:

```go
import "github.com/hyp3rd/sectools/pkg/mfa"

key, err := mfa.GenerateTOTPKey("sectools", "user@example.com")
if err != nil {
 panic(err)
}

// Show key.Image(256, 256) as a QR code, or key.Secret() for manual entry.

// Confirm that the app produces a valid code before enabling the factor.
totp, err := key.TOTP()
if err != nil {
 panic(err)
}

step, err := totp.Verify(ctx, codeFromUser, 0)
if err != nil {
 return err
}

// Store key.Secret() (encrypted) and step with the user's account.
```

### TOTP

```go
func NewTOTP(secret string, opts ...TOTPOption) (*TOTP, error)
func (t *TOTP) Generate() (string, error)
func (t *TOTP) Verify(ctx context.Context, code string, lastStep uint64) (uint64, error)
```

Behavior:

- The secret is base32. Lower case, padding, spaces and hyphens are accepted. It must decode to 16 to 64 bytes.
- `Verify` accepts a code only for a time step later than `lastStep`, so a code cannot be used twice. Pass the step
  returned by the previous successful verification, or `0` if there has been none, and store the returned step
  before granting access.
- The current step and the steps within the allowed skew are checked. If one code matches two steps, the newer one
  is returned.
- On failure `lastStep` is returned unchanged, so storing the result is always safe.
- White space and hyphens in the code are ignored (`"123 456"`).
- Persist the new step with a compare-and-swap on the old one (`UPDATE ... WHERE last_step = ?`); two requests
  carrying the same code can arrive at once.

Options:

- `WithTOTPDigits`, `WithTOTPAlgorithm`: as for keys; they must match the authenticator.
- `WithTOTPPeriod`: whole seconds from 15s to 5m (default 30s).
- `WithTOTPAllowedSkew`: steps accepted before and after the current one, 0 to 3 (default 1).
- `WithTOTPSecretMinBytes`: smallest accepted secret, 10 to 64 bytes (default 16).
- `WithTOTPClock`: replaces `time.Now`, for tests.
- `WithTOTPRateLimiter`: see [Rate limiting](#rate-limiting).

Example:

```go
totp, err := mfa.NewTOTP(user.Secret)
if err != nil {
 return err
}

step, err := totp.Verify(ctx, code, user.LastStep)
if err != nil {
 return err // deny
}

// Fails if another request already advanced the step.
return store.AdvanceStep(ctx, user.ID, user.LastStep, step)
```

### HOTP

```go
func NewHOTP(secret string, opts ...HOTPOption) (*HOTP, error)
func (h *HOTP) Generate(counter uint64) string
func (h *HOTP) Verify(ctx context.Context, code string, counter uint64) (uint64, error)
func (h *HOTP) Resync(ctx context.Context, first, second string, counter uint64) (uint64, error)
```

Behavior:

- `Verify` checks the stored counter and the look-ahead window after it, and returns the counter to store next
  (the matching counter plus one). If a code matches more than one counter in the window, the highest is used, so
  no code is accepted twice.
- `Resync` takes two consecutive codes and searches a wider window, for tokens that have run ahead.
- On failure the counter is returned unchanged. A returned counter is never lower than the one passed in, and a
  counter at its maximum is refused with `ErrMFAInvalidCounter` rather than wrapping to zero.
- Persist the new counter with a compare-and-swap on the old one.

Options:

- `WithHOTPDigits`, `WithHOTPAlgorithm`: as for keys; they must match the token.
- `WithHOTPWindow`: look-ahead of `Verify`, 0 to 10 counters (default 3).
- `WithHOTPResyncWindow`: window of `Resync`, 0 to 20 counters (default 10).
- `WithHOTPSecretMinBytes`: smallest accepted secret, 10 to 64 bytes (default 16).
- `WithHOTPRateLimiter`: see [Rate limiting](#rate-limiting).

### Backup codes

```go
func NewBackupCodeManager(opts ...BackupOption) (*BackupCodeManager, error)
func (m *BackupCodeManager) Generate() (BackupCodeSet, error)
func (m *BackupCodeManager) Verify(ctx context.Context, code string, hashes []string) (int, error)
```

Behavior:

- `Generate` returns `Codes` to show the user once and `Hashes` to store, in the same order.
- By default a set has 10 codes of 12 characters (60 bits each), displayed as `XXXX-XXXX-XXXX` and hashed with
  Argon2id (`password.Argon2idInteractive()`).
- `Verify` returns the index of the hash the code matches, or `-1` with an error. Delete that hash before granting
  access: delete the one row and check that a row was deleted. Writing back "the hashes that are left" lets two
  concurrent requests spend the same code.
- Input is normalized: lower case, spaces and hyphens are accepted. Malformed input is rejected before any hashing.
- A stored hash that cannot be read does not block the other codes. If nothing matches and a hash was unreadable,
  the error is `ErrMFABackupVerificationFailed`, not `ErrMFAInvalidCode`.
- A wrong code is hashed once per stored hash. With the default hasher each hash takes milliseconds of CPU time on
  up to four cores and 64 MiB of memory, so always rate limit verification.
- Argon2id parameters are read from each stored hash, so changing the preset does not invalidate stored codes.
  Argon2id and bcrypt hashes cannot be mixed in one manager.

Options:

- `WithBackupCodeCount`: 1 to 20 codes (default 10).
- `WithBackupCodeLength`: 8 to 32 characters (default 12). Changing it invalidates stored codes.
- `WithBackupCodeGroupSize`: characters between hyphens (default 4; 0 disables grouping).
- `WithBackupCodeAlphabet`: at least 16 distinct characters from A-Z and 0-9. The default omits I, O, 0 and 1.
- `WithBackupHasherArgon2id`, `WithBackupHasherBcrypt`, `WithBackupHasher`: choose one.
- `WithBackupCodeReader`: replaces `crypto/rand.Reader`, for tests.
- `WithBackupRateLimiter`: see [Rate limiting](#rate-limiting).

Example:

```go
manager, err := mfa.NewBackupCodeManager()
if err != nil {
 panic(err)
}

set, err := manager.Generate()
if err != nil {
 panic(err)
}

// Show set.Codes to the user once and store set.Hashes.

index, err := manager.Verify(ctx, code, storedHashes)
if err != nil {
 return err // deny
}

// Fails unless exactly this hash is still stored.
return store.DeleteBackupHash(ctx, user.ID, storedHashes[index])
```

### Rate limiting

```go
type RateLimiter interface {
 Allow(ctx context.Context) (bool, error)
 Record(ctx context.Context, success bool)
}

type RateLimiterFunc func(ctx context.Context) (bool, error)
```

Behavior:

- A six-digit code can be guessed in a million tries and, with the default skew, three codes are valid at any moment.
  Verification must be rate limited per account.
- With a limiter attached, each verification calls `Allow`, checks the code, then calls `Record` with the outcome.
  If `Allow` returns `false` or an error, the code is not checked and the error matches `ErrMFARateLimited`.
- The limit must apply per account, and a limiter is not told which account is being verified. Either give each
  account its own limiter (natural for `TOTP` and `HOTP`, which are built per account), or use one limiter that
  reads the account from the context passed to `Verify`.
- A `BackupCodeManager` is normally shared by all accounts, so its limiter must read the account from the context.
  A limiter with a single count on a shared verifier limits everyone together: one account under attack locks the
  others out, and any successful sign-in gives the attacker a fresh start.
- `Record` receives the context without its cancellation, so an outcome is still stored after a client disconnects.
- To lock after consecutive failures, count the attempt in `Allow` and clear the count in `Record` on success.
  Counting failures in `Record` instead lets simultaneous requests all pass `Allow` first.
- `RateLimiterFunc` adapts a function that only meters the rate of attempts, such as a token bucket.

### MFA errors

Errors carry detail and are matched with `errors.Is`.

- `ErrMFAInvalidCode`: the code is malformed, wrong, or already used. Show users one message for all three.
- `ErrMFACodeReused`: a TOTP code was correct but already used. It also matches `ErrMFAInvalidCode`.
- `ErrMFARateLimited`: a rate limiter refused the attempt or could not be consulted.
- `ErrMFAInvalidCounter`: an HOTP counter has no room left to advance.
- `ErrMFAInvalidTime`: the clock is before the Unix epoch.
- `ErrMFAInvalidSecret`, `ErrMFASecretTooShort`, `ErrMFASecretTooLong`: a secret was rejected.
- `ErrMFAInvalidKeyURI`: an `otpauth://` URI was rejected.
- `ErrMFAMissingIssuer`, `ErrMFAMissingAccountName`: a key was requested without a name.
- `ErrInvalidMFAConfig`, `ErrMFAConflictingOptions`: an option is out of range or contradicts another. The message
  names the setting.
- `ErrMFABackupGenerationFailed`, `ErrMFABackupHashFailed`, `ErrMFABackupVerificationFailed`: a backup-code
  operation could not be carried out.

The package never writes a secret, a code or a key URI into an error. Errors from a custom `RateLimiter` or
`BackupHasher` are wrapped as they are.

### Migrating pkg/mfa from v1.3.0

The package no longer depends on `github.com/pquerna/otp`. Secrets, stored backup-code hashes and the numeric values
of `Algorithm` and `Digits` are unchanged, so no stored data needs converting.

| v1.3.0                                                                    | Now                                                                        |
| ------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `GenerateTOTPKey(WithTOTPKeyIssuer(i), WithTOTPKeyAccountName(a))`        | `GenerateTOTPKey(i, a)` (same for `GenerateHOTPKey`)                       |
| `*otp.Key`                                                                | `*mfa.Key`                                                                 |
| `key.String()` returned the URI                                           | `key.URL()`; `key.String()` is a redacted description                      |
| `key.Period()` returned seconds as `uint64`                               | `key.Period()` returns a `time.Duration`                                   |
| `otp.NewKeyFromURL(uri)`                                                  | `mfa.ParseKeyURI(uri)`                                                     |
| `totp.Verify(code) (bool, error)`                                         | `totp.Verify(ctx, code, lastStep) (step, error)`                           |
| `totp.VerifyWithStep(code) (bool, uint64, error)`                         | `totp.Verify(ctx, code, lastStep) (step, error)`                           |
| `hotp.Generate(counter) (string, error)`                                  | `hotp.Generate(counter) string`                                            |
| `hotp.Verify(code, counter) (bool, uint64, error)`                        | `hotp.Verify(ctx, code, counter) (next, error)`                            |
| `hotp.Resync(code1, code2, counter) (bool, uint64, error)`                | `hotp.Resync(ctx, first, second, counter) (next, error)`                   |
| `manager.Verify(code, hashes) (bool, []string, error)`                    | `manager.Verify(ctx, code, hashes) (index, error)`; delete `hashes[index]` |
| `RateLimiter.Allow() (bool, error)`                                       | `Allow(ctx) (bool, error)` and `Record(ctx, success)`                      |
| a malformed code returned `ErrMFAInvalidCode`, a wrong one `(false, nil)` | both return `ErrMFAInvalidCode`                                            |
| `Algorithm` and `Digits` were aliases of the `otp` types                  | they are types of this package, with the same constants                    |
| backup codes hashed with `password.Argon2idBalanced()` by default         | `password.Argon2idInteractive()` by default; old hashes still verify       |

Behavior that changed without a change of signature:

- Errors now carry detail. Compare them with `errors.Is`: `err == mfa.ErrMFASecretTooShort` still compiles and no
  longer matches.
- A code may be typed with white space or hyphens (`"123 456"`). v1.3.0 rejected it.
- A secret whose base32 text has an impossible length (a stray or missing character) is rejected by `NewTOTP` and
  `NewHOTP`. v1.3.0 accepted it there and then failed on every `Generate` and `Verify`.
- Only ASCII white space and hyphens are stripped from a secret, and only ASCII letters are upper-cased. v1.3.0 also
  accepted other Unicode spaces around a secret and a few non-ASCII letters that upper-case to ASCII ones.
- A clock before the Unix epoch is an error (`ErrMFAInvalidTime`). v1.3.0 computed a code for it.
- Issuer and account names containing a colon or control characters are rejected.
- An HOTP code that matches two counters in the look-ahead window advances the counter past both. v1.3.0 stopped at
  the first.
- A correct backup code is accepted even when another stored hash cannot be read. v1.3.0 failed the whole
  verification. A wrong code in that situation returns `ErrMFABackupVerificationFailed`, as before.

## pkg/password

```go
func NewArgon2id(params Argon2idParams) (*Argon2idHasher, error)
func Argon2idInteractive() Argon2idParams
func Argon2idBalanced() Argon2idParams
func Argon2idHighSecurity() Argon2idParams
func (h *Argon2idHasher) Hash(password []byte) (string, error)
func (h *Argon2idHasher) Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error)

func NewBcrypt(cost int) (*BcryptHasher, error)
func (h *BcryptHasher) Hash(password []byte) (string, error)
func (h *BcryptHasher) Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error)

func ConstantTimeCompare(a, b []byte) bool
```

Behavior:

- Argon2id hashes are encoded in PHC format and include parameters.
- `Verify` returns `needsRehash` when parameters or cost drift from the current preset.
- Bcrypt rejects passwords longer than 72 bytes to avoid silent truncation.

## pkg/validate

### Email validation

```go
func NewEmailValidator(opts ...EmailOption) (*EmailValidator, error)
func (v *EmailValidator) Validate(ctx context.Context, input string) (EmailResult, error)
```

Behavior:

- Rejects display names by default; use `WithEmailAllowDisplayName(true)` to permit.
- Validates local part syntax (dot-atom by default); quoted local parts are optional.
- Validates domain labels and length; IDN domains require `WithEmailAllowIDN(true)`.
- Optional DNS verification with `WithEmailVerifyDomain(true)` using MX and optional A/AAAA fallback.

### URL validation

```go
func NewURLValidator(opts ...URLOption) (*URLValidator, error)
func (v *URLValidator) Validate(ctx context.Context, raw string) (URLResult, error)
```

Behavior:

- Enforces `https` only; non-https schemes are rejected (including if configured).
- Rejects userinfo by default; use `WithURLAllowUserInfo(true)` to permit.
- Blocks private/loopback IPs by default; use `WithURLAllowPrivateIP(true)` to permit.
- Optional redirect checks with `WithURLCheckRedirects` and an HTTP client.
- Optional reputation checks with `WithURLReputationChecker`.

## pkg/tokens

### Token generation and validation

```go
func NewGenerator(opts ...TokenOption) (*TokenGenerator, error)
func (g *TokenGenerator) Generate() (string, error)
func NewValidator(opts ...TokenOption) (*TokenValidator, error)
func (v *TokenValidator) Validate(token string) ([]byte, error)
```

Behavior:

- Generates cryptographically secure random tokens (base64url by default).
- Enforces minimum entropy (bits) and optional minimum byte length.
- Rejects tokens over the configured max length or with whitespace.

## pkg/encoding

### Base64/Hex encoding

```go
func EncodeBase64(data []byte, opts ...Base64Option) (string, error)
func DecodeBase64(input string, opts ...Base64Option) ([]byte, error)
func EncodeHex(data []byte, opts ...HexOption) (string, error)
func DecodeHex(input string, opts ...HexOption) ([]byte, error)
```

Behavior:

- Enforces max input length and rejects whitespace.
- Uses base64url without padding by default.

### JSON decoding

```go
func EncodeJSON(value any, opts ...JSONOption) ([]byte, error)
func DecodeJSON(data []byte, value any, opts ...JSONOption) error
func DecodeJSONReader(reader io.Reader, value any, opts ...JSONOption) error
```

Behavior:

- Uses go-json under the hood for encoding/decoding.
- Disallows unknown fields by default; can be toggled.
- Rejects payloads larger than the configured max size.
- Rejects trailing data after the first JSON value.

## pkg/limits

### Size-bounded decoding

```go
func ReadAll(reader io.Reader, opts ...Option) ([]byte, error)
func DecodeJSON(reader io.Reader, value any, opts ...Option) error
func DecodeYAML(reader io.Reader, value any, opts ...Option) error
func DecodeXML(reader io.Reader, value any, opts ...Option) error
```

Behavior:

- Enforces a maximum input size (default 1 MiB).
- Rejects inputs that exceed the configured limit.
- YAML decoding rejects unknown fields by default (override with `WithYAMLAllowUnknownFields(true)`).

Example:

```go
import "github.com/hyp3rd/sectools/pkg/limits"

var payload map[string]any
err := limits.DecodeJSON(reader, &payload, limits.WithMaxBytes(1<<20))
if err != nil {
 panic(err)
}
```

## pkg/secrets

### Secret detection

```go
func NewSecretDetector(opts ...SecretDetectOption) (*SecretDetector, error)
func (d *SecretDetector) Detect(input string) ([]SecretMatch, error)
func (d *SecretDetector) DetectAny(input string) error
func (d *SecretDetector) Redact(input string) (string, []SecretMatch, error)
```

Behavior:

- Uses heuristic regex patterns for common secret formats.
- Limits input size to prevent large payload scanning.
- Can redact detected secrets using a configured mask.

### Redaction helpers

```go
func NewRedactor(opts ...RedactorOption) (*Redactor, error)
func (r *Redactor) RedactFields(fields map[string]any) map[string]any
func (r *Redactor) RedactString(input string) string
```

Behavior:

- Redacts sensitive keys like `password`, `token`, `authorization`.
- Can use `SecretDetector` to redact secrets inside string values.

## pkg/tlsconfig

### TLS configs

```go
func NewClientConfig(opts ...Option) (*tls.Config, error)
func NewServerConfig(opts ...Option) (*tls.Config, error)
```

Behavior:

- Defaults to TLS 1.2+ with curated TLS 1.2 cipher suites.
- Supports TLS 1.3 only mode via `WithTLS13Only`.
- Supports hybrid post-quantum key exchange via `WithPostQuantumKeyExchange` (X25519MLKEM768).
- Supports mTLS through `WithClientAuth` and `WithClientCAs`.

Notes:

- `WithPostQuantumKeyExchange` only applies to TLS 1.3 handshakes; peers without support will negotiate X25519.
- Prefer `WithRootCAs` and `WithServerName` over `WithInsecureSkipVerify` in production.

Examples:

```go
package main

import (
 "crypto/tls"

 "github.com/hyp3rd/sectools/pkg/tlsconfig"
)

func main() {
 cfg, err := tlsconfig.NewServerConfig(
  tlsconfig.WithCertificates(tls.Certificate{}),
  tlsconfig.WithPostQuantumKeyExchange(),
  tlsconfig.WithClientAuth(tls.RequireAndVerifyClientCert),
 )
 if err != nil {
  panic(err)
 }

 _ = cfg
}
```

```go
package main

import (
 "crypto/x509"

 "github.com/hyp3rd/sectools/pkg/tlsconfig"
)

func main() {
 roots, err := x509.SystemCertPool()
 if err != nil {
  panic(err)
 }

 cfg, err := tlsconfig.NewClientConfig(
  tlsconfig.WithRootCAs(roots),
  tlsconfig.WithServerName("api.example.com"),
  tlsconfig.WithTLS13Only(),
  tlsconfig.WithPostQuantumKeyExchange(),
 )
 if err != nil {
  panic(err)
 }

 _ = cfg
}
```

## pkg/sanitize

### HTML sanitization

```go
func NewHTMLSanitizer(opts ...HTMLOption) (*HTMLSanitizer, error)
func (s *HTMLSanitizer) Sanitize(input string) (string, error)
```

Behavior:

- Escapes HTML by default (`HTMLSanitizeEscape`).
- Supports stripping tags to plain text with `WithHTMLMode(HTMLSanitizeStrip)`.
- Allows custom policies via `WithHTMLPolicy`.

### Markdown sanitization

```go
func NewMarkdownSanitizer(opts ...MarkdownOption) (*MarkdownSanitizer, error)
func (s *MarkdownSanitizer) Sanitize(input string) (string, error)
```

Behavior:

- Escapes raw HTML by default.
- Allows raw HTML with `WithMarkdownAllowRawHTML(true)`.

### SQL sanitization

```go
func NewSQLSanitizer(opts ...SQLOption) (*SQLSanitizer, error)
func (s *SQLSanitizer) Sanitize(input string) (string, error)
```

Behavior:

- Identifier mode rejects unsafe characters and can allow dotted identifiers.
- Literal mode escapes single quotes using SQL-standard doubling.
- LIKE mode escapes `%`/`_` and the configured escape character.
- Always prefer parameterized queries; sanitization is a safety net.

### SQL injection detection

```go
func NewSQLInjectionDetector(opts ...SQLDetectOption) (*SQLInjectionDetector, error)
func (d *SQLInjectionDetector) Detect(input string) error
```

Behavior:

- Flags common SQL injection patterns (comments, statement separators, tautologies).
- The detector is heuristic; tune patterns if your input includes SQL-like content.

### NoSQL injection detection

```go
func NewNoSQLInjectionDetector(opts ...NoSQLDetectOption) (*NoSQLInjectionDetector, error)
func (d *NoSQLInjectionDetector) Detect(input string) error
```

Behavior:

- Flags common NoSQL operator usage (`$ne`, `$where`, `$regex`).
- The detector is heuristic; tune the operator list if your input includes JSON-like data.

### Filename sanitization

```go
func NewFilenameSanitizer(opts ...FilenameOption) (*FilenameSanitizer, error)
func (s *FilenameSanitizer) Sanitize(input string) (string, error)
```

Behavior:

- Normalizes a single filename or path segment.
- Replaces disallowed characters with a configurable replacement rune.
- Rejects empty results and reserved dot segments.

## pkg/memory

`SecureBuffer` is a public type for holding sensitive data in memory.
Use `NewSecureBuffer` to wrap a byte slice or `NewSecureBufferFromReader` for bounded reads.

Key behaviors:

- Copies input data into an internal byte slice protected by a mutex.
- `Bytes()` and `BytesCopy()` return a copy of the internal data.
- `String()` and `UnsafeString()` return string copies that cannot be zeroized; prefer `BytesCopy()` for sensitive data.
- `Clear()` overwrites the buffer (random data then zeros), releases the slice, and clears the finalizer.
- `ClearFast()` skips the random overwrite and only zeroes the buffer.
- `ZeroBytes()` zeroes a byte slice in place.
- `Lock()`/`Unlock()` attempt to prevent swapping to disk (best-effort; may return `ErrLockUnsupported`).
- A finalizer calls `Clear()` as a best-effort fallback; it is not deterministic.

## pkg/converters

### SafeUint64FromInt

```go
func SafeUint64FromInt(value int) (uint64, error)
```

- Returns `ErrNegativeValue` when the input is negative.

### SafeUint64FromInt64

```go
func SafeUint64FromInt64(value int64) (uint64, error)
```

- Returns `ErrNegativeValue` when the input is negative.

### SafeIntFromInt64

```go
func SafeIntFromInt64(value int64) (int, error)
```

- Returns an error if the value overflows the native `int` size on the current platform.

### Generic converters

```go
func ToInt64[T Integer](value T) (int64, error)
func ToInt32[T Integer](value T) (int32, error)
func ToInt[T Integer](value T) (int, error)
func ToUint64[T Integer](value T) (uint64, error)
func ToUint32[T Integer](value T) (uint32, error)
func ToUint[T Integer](value T) (uint, error)
```

- Accepts any integer type, including custom types with integer underlying types.
- Returns `ErrNegativeValue` for negative inputs to unsigned targets.
- Returns `ErrOverflow` when the value does not fit in the target type.

### Additional converters

- `SafeUintFromInt64`
- `SafeUint32FromInt64`
- `SafeUint16FromInt64`
- `SafeUint8FromInt64`
- `SafeIntFromUint64`
- `SafeInt32FromInt64`
- `SafeInt16FromInt64`
- `SafeInt8FromInt64`
- `SafeInt64FromUint64`
- `SafeUint32FromUint64`

Example:

```go
package main

import (
 "fmt"

 "github.com/hyp3rd/sectools/pkg/converters"
)

func main() {
 value, err := converters.SafeUint64FromInt64(42)
 fmt.Println(value, err)
}
```

## Testing and linting

```bash
go test ./...
make lint
```
