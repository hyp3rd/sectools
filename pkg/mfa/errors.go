package mfa

import "github.com/hyp3rd/ewrap"

// Errors returned by this package.
//
// Most of them are wrapped with detail about what was wrong, so test for them
// with [errors.Is] and never with ==.
var (
	// ErrInvalidMFAConfig indicates that an option or argument is out of range.
	// The wrapped message names the setting and the accepted values.
	ErrInvalidMFAConfig = ewrap.New("invalid mfa config")
	// ErrMFAConflictingOptions indicates that two options contradict each other.
	ErrMFAConflictingOptions = ewrap.New("mfa options are conflicting")
	// ErrMFAMissingIssuer indicates that a key was requested without an issuer.
	ErrMFAMissingIssuer = ewrap.New("mfa issuer is required")
	// ErrMFAMissingAccountName indicates that a key was requested without an account name.
	ErrMFAMissingAccountName = ewrap.New("mfa account name is required")
	// ErrMFAInvalidSecret indicates that a secret is empty or is not valid base32.
	ErrMFAInvalidSecret = ewrap.New("mfa secret is invalid")
	// ErrMFASecretTooShort indicates that a secret has fewer bytes than the configured minimum.
	ErrMFASecretTooShort = ewrap.New("mfa secret is too short")
	// ErrMFASecretTooLong indicates that a secret has more bytes than the package accepts.
	ErrMFASecretTooLong = ewrap.New("mfa secret is too long")
	// ErrMFAInvalidCode indicates that a one-time password or backup code was
	// rejected: it is malformed, does not match, or was already used. Show users
	// one message for all three.
	ErrMFAInvalidCode = ewrap.New("mfa otp code is invalid")
	// ErrMFACodeReused indicates that a one-time password matched a time step
	// that was already accepted. Errors that match it also match
	// [ErrMFAInvalidCode], so it only needs handling where a replay should be
	// logged or alerted on.
	ErrMFACodeReused = ewrap.New("mfa otp code was already used")
	// ErrMFARateLimited indicates that a [RateLimiter] refused the attempt or
	// could not be consulted. The verification did not run.
	ErrMFARateLimited = ewrap.New("mfa rate limit exceeded")
	// ErrMFABackupGenerationFailed indicates that backup codes could not be generated.
	ErrMFABackupGenerationFailed = ewrap.New("mfa backup code generation failed")
	// ErrMFABackupHashFailed indicates that a backup code could not be hashed.
	ErrMFABackupHashFailed = ewrap.New("mfa backup code hashing failed")
	// ErrMFABackupVerificationFailed indicates that a backup code could not be
	// checked against the stored hashes, for example because a hash is corrupt.
	ErrMFABackupVerificationFailed = ewrap.New("mfa backup code verification failed")
	// ErrMFAInvalidCounter indicates that an HOTP counter has no room left to advance.
	ErrMFAInvalidCounter = ewrap.New("mfa counter is invalid")
	// ErrMFAInvalidTime indicates that the clock reported a time before the Unix
	// epoch, for which no time step is defined.
	ErrMFAInvalidTime = ewrap.New("mfa clock time is invalid")
	// ErrMFAInvalidKeyURI indicates that an otpauth:// URI is malformed or
	// describes a key this package does not support.
	ErrMFAInvalidKeyURI = ewrap.New("mfa key uri is invalid")
)
