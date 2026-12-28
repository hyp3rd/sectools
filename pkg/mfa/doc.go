// Package mfa provides second factors for sign-in: time-based one-time
// passwords (TOTP, RFC 6238), counter-based one-time passwords (HOTP, RFC
// 4226), and single-use backup codes.
//
// The package is stateless. It creates keys, computes codes and checks them;
// the application stores the secrets, the last accepted time step or counter,
// and the hashes of unused backup codes. Every verification therefore takes
// the stored state as an argument and returns the state to store next.
//
// # Enrolling a user
//
// Create a [Key], show it to the user's authenticator app, and confirm that
// the app produces a valid code before turning the second factor on:
//
//	key, err := mfa.GenerateTOTPKey("Acme", "alice@example.com")
//	// Show key.Image(256, 256) as a QR code, or key.Secret() for manual entry.
//
//	totp, err := key.TOTP()
//	step, err := totp.Verify(ctx, codeFromUser, 0)
//	// On success, store key.Secret() (encrypted) and step for this user.
//
// The defaults (six digits, HMAC-SHA1, 30 seconds) are the only settings
// every authenticator app supports. If you change them, store the chosen
// values next to the secret: the verifier must be built with the same ones.
//
// # Verifying a code
//
// Build a verifier from the stored secret and pass the stored state in:
//
//	totp, err := mfa.NewTOTP(secret)
//	step, err := totp.Verify(ctx, code, lastStep)
//	if err != nil {
//		// Deny. See below for what the error can be.
//	}
//	// Store step, then grant access.
//
// [TOTP.Verify] only accepts a code for a time step later than lastStep, so a
// code cannot be used twice. [HOTP.Verify] takes the stored counter and
// returns the next one. When a verification fails, the state comes back
// unchanged, so storing the result is always safe.
//
// Two requests carrying the same code can arrive at once. Store the new state
// with a compare-and-swap on the old one (for example, UPDATE ... WHERE
// last_step = ?) and deny the request whose update changes no row.
//
// # Errors
//
// A nil error is the only sign of success. Failures are reported through
// sentinel errors that carry detail, so test for them with [errors.Is]:
//
//   - [ErrMFAInvalidCode]: the code is malformed, wrong, or already used.
//     Tell the user it was not accepted, and nothing more.
//   - [ErrMFACodeReused]: the code was right but already used. It also matches
//     ErrMFAInvalidCode; check for it only to log or alert on replays.
//   - [ErrMFARateLimited]: the attempt was refused before the code was looked
//     at.
//   - anything else: the verification could not be carried out. Treat it as a
//     server error, and still deny.
//
// # Backup codes
//
// A [BackupCodeManager] generates a set of random codes for the user to keep
// and the hashes for the application to store. Verifying a code reports which
// hash it matched; the application deletes that hash, and the code is spent.
//
// # Limiting guesses
//
// A six-digit code can be guessed in a million tries, and with the default
// skew three codes are valid at any moment. Verification must be rate
// limited, per account, to be worth anything. Attach a [RateLimiter] to a
// verifier, or enforce the limit before calling it. A limiter on a verifier
// that several accounts share has to tell the accounts apart; see
// [RateLimiter].
//
// # Handling secrets
//
// A TOTP or HOTP secret has to be stored in a form the server can read back,
// unlike a password, so encrypt it at rest and keep the key elsewhere. Never
// log a secret, a [Key.URL] or a backup code. This package never writes them
// into an error, and the fmt package never prints the secret of a [Key] or of
// a verifier, however the value is formatted or nested. Errors from a
// [RateLimiter] or [BackupHasher] of your own are passed on as they are.
//
// Codes are compared in constant time. Secrets are held in ordinary Go memory
// and are not wiped after use.
//
// # Compatibility
//
// Codes follow RFC 4226 and RFC 6238 and are checked against the test vectors
// of both. Key URIs follow the Key Uri Format that Google Authenticator
// introduced and other apps adopted.
package mfa
