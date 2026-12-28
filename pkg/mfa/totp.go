package mfa

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/hyp3rd/sectools/pkg/converters"
)

const (
	totpDefaultPeriod = 30 * time.Second
	totpMinPeriod     = 15 * time.Second
	totpMaxPeriod     = 5 * time.Minute
	totpDefaultSkew   = 1
	totpMaxSkew       = 3
)

// TOTP generates and verifies time-based one-time passwords as specified by
// RFC 6238.
//
// Time is divided into steps of one period (30 seconds by default), counted
// from the Unix epoch. A code is derived from a shared secret and the number
// of the step in which it was generated.
//
// TOTP holds no state. To stop a code from being accepted twice, the caller
// stores the step returned by [TOTP.Verify] and passes it to the next call.
//
// A TOTP is immutable and safe for concurrent use.
type TOTP struct {
	engine engine
	period uint64
	skew   uint64
	now    func() time.Time
	guard  guard
}

// NewTOTP returns a TOTP for the given base32 secret.
//
// The secret may be upper or lower case, may carry padding, and may be grouped
// with spaces or hyphens. It must decode to between 16 and 64 bytes; use
// [WithTOTPSecretMinBytes] to accept older, shorter secrets.
//
// Without options the verifier expects six-digit HMAC-SHA1 codes that change
// every 30 seconds, and tolerates one step of clock drift in either direction.
// Those are the settings every authenticator app supports. A nil option is
// ignored. Errors match [ErrInvalidMFAConfig], [ErrMFAInvalidSecret],
// [ErrMFASecretTooShort] or [ErrMFASecretTooLong], and never contain the
// secret.
func NewTOTP(secret string, opts ...TOTPOption) (*TOTP, error) {
	cfg := totpConfig{
		verifierConfig: defaultVerifierConfig(),
		period:         totpDefaultPeriod,
		skew:           totpDefaultSkew,
		clock:          time.Now,
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		err := opt(&cfg)
		if err != nil {
			return nil, err
		}
	}

	otp, err := newEngine(secret, cfg.codeParams, cfg.minSecretBytes)
	if err != nil {
		return nil, err
	}

	return &TOTP{
		engine: otp,
		// #nosec G115 -- validatePeriod keeps the period between 15 seconds and 5 minutes.
		period: uint64(cfg.period / time.Second),
		skew:   cfg.skew,
		now:    cfg.clock,
		guard:  guard{limiter: cfg.limiter},
	}, nil
}

// Generate returns the code for the current time step.
//
// Servers rarely need it; it exists for tests, for software tokens, and for
// delivering a code out of band. The error matches [ErrMFAInvalidTime] if the
// clock reports a time before the Unix epoch.
func (t *TOTP) Generate() (string, error) {
	step, err := t.currentStep()
	if err != nil {
		return "", err
	}

	return t.engine.format(step), nil
}

// Verify checks code against the current time step and the steps within the
// allowed skew, and returns the step the code belongs to.
//
// lastStep is the step returned by the previous successful verification for
// this secret, or 0 if there has been none. Only codes for a later step are
// accepted, which is what makes each code single-use, as RFC 6238 section 5.2
// requires. Persist the returned step before granting access, with a
// compare-and-swap on the previous value, so that two concurrent requests
// cannot both spend one code. If lastStep is ahead of the clock, for example
// because the clock was set back, codes are refused until time catches up.
//
// On failure Verify returns lastStep unchanged together with an error:
//
//   - [ErrMFAInvalidCode] if the code is malformed or does not match;
//   - [ErrMFACodeReused], which also matches ErrMFAInvalidCode, if the code is
//     correct for a step that is not later than lastStep;
//   - [ErrMFAInvalidTime] if the clock reports a time before the Unix epoch;
//   - [ErrMFARateLimited] if a [RateLimiter] refused the attempt.
//
// White space and hyphens in code are ignored, so "123 456" is accepted. ctx
// is only used by the rate limiter, if one is configured.
func (t *TOTP) Verify(ctx context.Context, code string, lastStep uint64) (uint64, error) {
	err := t.guard.admit(ctx)
	if err != nil {
		return lastStep, err
	}

	step, err := t.verify(code, lastStep)
	t.guard.settle(ctx, err)

	return step, err
}

func (t *TOTP) verify(code string, lastStep uint64) (uint64, error) {
	want, ok := t.engine.parse(code)
	if !ok {
		return lastStep, ErrMFAInvalidCode
	}

	current, err := t.currentStep()
	if err != nil {
		return lastStep, err
	}

	// The window is clipped at both ends of the uint64 range, so it holds at
	// least the current step and the loop below cannot wrap around.
	first := current - min(t.skew, current)
	last := current + min(t.skew, math.MaxUint64-current)

	var (
		accepted uint64
		fresh    bool
		reused   bool
	)

	mac := t.engine.mac()

	// Every step in the window is examined, oldest first, and the newest match
	// wins. Stopping at the first match would be unsafe in the rare case that
	// one code is valid for two steps: accepting it for the older step would
	// leave it usable once more for the newer one.
	for step := first; ; step++ {
		if t.engine.matches(mac, step, want) {
			if step > lastStep {
				accepted, fresh = step, true
			} else {
				reused = true
			}
		}

		if step == last {
			break
		}
	}

	switch {
	case fresh:
		return accepted, nil
	case reused:
		return lastStep, fmt.Errorf("%w: %w", ErrMFAInvalidCode, ErrMFACodeReused)
	default:
		return lastStep, ErrMFAInvalidCode
	}
}

// currentStep returns the number of whole periods between the Unix epoch and
// the current time.
func (t *TOTP) currentStep() (uint64, error) {
	elapsed, err := converters.SafeUint64FromInt64(t.now().Unix())
	if err != nil {
		return 0, fmt.Errorf("%w: the clock is before the Unix epoch", ErrMFAInvalidTime)
	}

	return elapsed / t.period, nil
}

// TOTPOption configures [NewTOTP].
type TOTPOption func(*totpConfig) error

type totpConfig struct {
	verifierConfig

	period time.Duration
	skew   uint64
	clock  func() time.Time
}

// WithTOTPDigits sets the length of the codes to [DigitsSix] (the default) or
// [DigitsEight]. It must match the authenticator.
func WithTOTPDigits(digits Digits) TOTPOption {
	return func(cfg *totpConfig) error {
		return cfg.setDigits(digits)
	}
}

// WithTOTPAlgorithm sets the HMAC hash function. The default is
// [AlgorithmSHA1]. It must match the authenticator; see [Algorithm] for why
// the default is usually the right choice.
func WithTOTPAlgorithm(algorithm Algorithm) TOTPOption {
	return func(cfg *totpConfig) error {
		return cfg.setAlgorithm(algorithm)
	}
}

// WithTOTPPeriod sets how long each code is valid: a whole number of seconds
// from 15 seconds to 5 minutes. The default is 30 seconds. It must match the
// authenticator.
func WithTOTPPeriod(period time.Duration) TOTPOption {
	return func(cfg *totpConfig) error {
		err := validatePeriod(period)
		if err != nil {
			return err
		}

		cfg.period = period

		return nil
	}
}

// WithTOTPAllowedSkew sets how many time steps before and after the current
// one are also accepted, from 0 to 3. The default is 1.
//
// Skew absorbs clock drift and the time it takes to type a code. Each step of
// skew keeps a code valid for one more period on each side, and gives a guess
// two more codes to match, so keep it as small as users tolerate.
func WithTOTPAllowedSkew(skew uint) TOTPOption {
	return func(cfg *totpConfig) error {
		if skew > totpMaxSkew {
			return fmt.Errorf("%w: allowed skew must be at most %d steps, got %d", ErrInvalidMFAConfig, totpMaxSkew, skew)
		}

		cfg.skew = uint64(skew)

		return nil
	}
}

// WithTOTPSecretMinBytes sets the smallest secret [NewTOTP] accepts, from 10
// to 64 bytes. The default is 16.
//
// RFC 4226 requires at least 128 bits (16 bytes). Lower the minimum only to
// keep serving users who were enrolled with shorter secrets.
func WithTOTPSecretMinBytes(minBytes int) TOTPOption {
	return func(cfg *totpConfig) error {
		return cfg.setMinSecretBytes(minBytes)
	}
}

// WithTOTPClock replaces the time source, which is [time.Now] by default. It
// is meant for tests.
func WithTOTPClock(clock func() time.Time) TOTPOption {
	return func(cfg *totpConfig) error {
		if clock == nil {
			return fmt.Errorf("%w: clock must not be nil", ErrInvalidMFAConfig)
		}

		cfg.clock = clock

		return nil
	}
}

// WithTOTPRateLimiter makes [TOTP.Verify] consult limiter before every attempt
// and report the outcome to it afterwards. See [RateLimiter].
func WithTOTPRateLimiter(limiter RateLimiter) TOTPOption {
	return func(cfg *totpConfig) error {
		return cfg.setRateLimiter(limiter)
	}
}

// validatePeriod checks that a TOTP period is a whole number of seconds
// within the supported range.
func validatePeriod(period time.Duration) error {
	if period < totpMinPeriod || period > totpMaxPeriod || period%time.Second != 0 {
		return fmt.Errorf(
			"%w: period must be a whole number of seconds between %s and %s, got %s",
			ErrInvalidMFAConfig, totpMinPeriod, totpMaxPeriod, period,
		)
	}

	return nil
}
