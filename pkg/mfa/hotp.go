package mfa

import (
	"context"
	"fmt"
	"math"
)

const (
	hotpDefaultLookAhead    = 3
	hotpMaxLookAhead        = 10
	hotpDefaultResyncWindow = 10
	hotpMaxResyncWindow     = 20
)

// HOTP generates and verifies counter-based one-time passwords as specified by
// RFC 4226.
//
// Each code is derived from a shared secret and a counter that the token
// advances every time it produces a code. The server keeps its own copy of the
// counter; HOTP holds no state, so the caller passes the stored counter in and
// persists the counter that comes back.
//
// An HOTP is immutable and safe for concurrent use.
type HOTP struct {
	engine       engine
	lookAhead    uint64
	resyncWindow uint64
	guard        guard
}

// NewHOTP returns an HOTP for the given base32 secret.
//
// The secret may be upper or lower case, may carry padding, and may be grouped
// with spaces or hyphens. It must decode to between 16 and 64 bytes; use
// [WithHOTPSecretMinBytes] to accept older, shorter secrets.
//
// Without options the verifier expects six-digit HMAC-SHA1 codes and looks
// three counters ahead. A nil option is ignored. Errors match
// [ErrInvalidMFAConfig], [ErrMFAInvalidSecret], [ErrMFASecretTooShort] or
// [ErrMFASecretTooLong], and never contain the secret.
func NewHOTP(secret string, opts ...HOTPOption) (*HOTP, error) {
	cfg := hotpConfig{
		verifierConfig: defaultVerifierConfig(),
		lookAhead:      hotpDefaultLookAhead,
		resyncWindow:   hotpDefaultResyncWindow,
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

	return &HOTP{
		engine:       otp,
		lookAhead:    cfg.lookAhead,
		resyncWindow: cfg.resyncWindow,
		guard:        guard{limiter: cfg.limiter},
	}, nil
}

// Generate returns the code for counter.
//
// Servers rarely need it; it exists for tests, for software tokens, and for
// delivering a code out of band.
func (h *HOTP) Generate(counter uint64) string {
	return h.engine.format(counter)
}

// Verify checks code against the stored counter and the look-ahead window that
// follows it, and returns the counter to store next.
//
// A token's counter runs ahead of the server's whenever a code is generated
// but never submitted, so Verify also tries the next few counters (three by
// default, see [WithHOTPWindow]). On success it returns the matching counter
// plus one. If the code matches more than one counter in the window, the
// highest is used, so that no code is ever accepted twice. Persist the result
// before granting access, with a compare-and-swap on the previous value, so
// that two concurrent requests cannot both spend one code.
//
// On failure it returns counter unchanged together with an error matching
// [ErrMFAInvalidCode] (malformed or wrong code) or [ErrMFAInvalidCounter] (the
// counter is at its maximum and cannot advance), or [ErrMFARateLimited] (a
// [RateLimiter] refused the attempt). A returned counter is therefore never
// lower than the one passed in.
//
// ctx is only used by the rate limiter, if one is configured.
func (h *HOTP) Verify(ctx context.Context, code string, counter uint64) (uint64, error) {
	err := h.guard.admit(ctx)
	if err != nil {
		return counter, err
	}

	next, err := h.verify(code, counter)
	h.guard.settle(ctx, err)

	return next, err
}

// Resync recovers a token whose counter has run past the look-ahead window. It
// takes two consecutive codes from the token and returns the counter to store
// next.
//
// Requiring two codes in sequence lets Resync search a wider window (ten
// counters by default, see [WithHOTPResyncWindow]) without making a guess any
// more likely to succeed. On success it returns the counter after the second
// code. Failures are reported as by [HOTP.Verify], and the same advice on
// persisting the result applies.
func (h *HOTP) Resync(ctx context.Context, first, second string, counter uint64) (uint64, error) {
	err := h.guard.admit(ctx)
	if err != nil {
		return counter, err
	}

	next, err := h.resync(first, second, counter)
	h.guard.settle(ctx, err)

	return next, err
}

func (h *HOTP) verify(code string, counter uint64) (uint64, error) {
	want, ok := h.engine.parse(code)
	if !ok {
		return counter, ErrMFAInvalidCode
	}

	// The matching counter plus one must be representable.
	last, ok := windowEnd(counter, h.lookAhead, 1)
	if !ok {
		return counter, fmt.Errorf("%w: the counter space is exhausted", ErrMFAInvalidCounter)
	}

	mac := h.engine.mac()
	next, matched := counter, false

	// The whole window is examined and the highest match wins. Stopping at the
	// first match would be unsafe in the rare case that one code is valid for
	// two counters: accepting it for the lower one would leave it usable once
	// more for the higher one.
	for candidate := counter; candidate <= last; candidate++ {
		if h.engine.matches(mac, candidate, want) {
			next, matched = candidate+1, true
		}
	}

	if !matched {
		return counter, ErrMFAInvalidCode
	}

	return next, nil
}

func (h *HOTP) resync(first, second string, counter uint64) (uint64, error) {
	wantFirst, ok := h.engine.parse(first)
	if !ok {
		return counter, ErrMFAInvalidCode
	}

	wantSecond, ok := h.engine.parse(second)
	if !ok {
		return counter, ErrMFAInvalidCode
	}

	// Both codes and the counter that follows them must be representable.
	const codes = 2

	last, ok := windowEnd(counter, h.resyncWindow, codes)
	if !ok {
		return counter, fmt.Errorf("%w: the counter space is exhausted", ErrMFAInvalidCounter)
	}

	mac := h.engine.mac()
	next, matched := counter, false

	for candidate := counter; candidate <= last; candidate++ {
		// Both codes are computed for every candidate, so that the time taken
		// does not tell a guesser that the first code alone was right.
		firstMatches := h.engine.matches(mac, candidate, wantFirst)
		secondMatches := h.engine.matches(mac, candidate+1, wantSecond)

		if firstMatches && secondMatches {
			next, matched = candidate+codes, true
		}
	}

	if !matched {
		return counter, ErrMFAInvalidCode
	}

	return next, nil
}

// windowEnd returns the last counter of the window that starts at counter and
// extends size counters past it, clipped so that headroom further counters
// still fit in a uint64. It reports false when not even counter itself leaves
// that much room.
//
// The result is at most math.MaxUint64 - headroom, so with a headroom of at
// least one a loop that counts up to it cannot wrap around.
func windowEnd(counter, size, headroom uint64) (uint64, bool) {
	ceiling := math.MaxUint64 - headroom
	if counter > ceiling {
		return 0, false
	}

	return counter + min(size, ceiling-counter), true
}

// HOTPOption configures [NewHOTP].
type HOTPOption func(*hotpConfig) error

type hotpConfig struct {
	verifierConfig

	lookAhead    uint64
	resyncWindow uint64
}

// WithHOTPDigits sets the length of the codes to [DigitsSix] (the default) or
// [DigitsEight]. It must match the token.
func WithHOTPDigits(digits Digits) HOTPOption {
	return func(cfg *hotpConfig) error {
		return cfg.setDigits(digits)
	}
}

// WithHOTPAlgorithm sets the HMAC hash function. The default is
// [AlgorithmSHA1]. It must match the token.
func WithHOTPAlgorithm(algorithm Algorithm) HOTPOption {
	return func(cfg *hotpConfig) error {
		return cfg.setAlgorithm(algorithm)
	}
}

// WithHOTPWindow sets how many counters past the stored one [HOTP.Verify]
// tries, from 0 to 10. The default is 3.
//
// Every extra counter is one more code that an attacker's guess could match,
// so keep the window as small as users tolerate. With 0, a single unused code
// puts the token out of step until it is recovered with [HOTP.Resync].
func WithHOTPWindow(lookAhead uint) HOTPOption {
	return func(cfg *hotpConfig) error {
		if lookAhead > hotpMaxLookAhead {
			return fmt.Errorf("%w: look-ahead window must be at most %d, got %d", ErrInvalidMFAConfig, hotpMaxLookAhead, lookAhead)
		}

		cfg.lookAhead = uint64(lookAhead)

		return nil
	}
}

// WithHOTPResyncWindow sets how many counters past the stored one
// [HOTP.Resync] searches for a pair of consecutive codes, from 0 to 20. The
// default is 10.
func WithHOTPResyncWindow(window uint) HOTPOption {
	return func(cfg *hotpConfig) error {
		if window > hotpMaxResyncWindow {
			return fmt.Errorf("%w: resync window must be at most %d, got %d", ErrInvalidMFAConfig, hotpMaxResyncWindow, window)
		}

		cfg.resyncWindow = uint64(window)

		return nil
	}
}

// WithHOTPSecretMinBytes sets the smallest secret [NewHOTP] accepts, from 10
// to 64 bytes. The default is 16.
//
// RFC 4226 requires at least 128 bits (16 bytes). Lower the minimum only to
// keep serving tokens that were issued with shorter secrets.
func WithHOTPSecretMinBytes(minBytes int) HOTPOption {
	return func(cfg *hotpConfig) error {
		return cfg.setMinSecretBytes(minBytes)
	}
}

// WithHOTPRateLimiter makes [HOTP.Verify] and [HOTP.Resync] consult limiter
// before every attempt and report the outcome to it afterwards. See
// [RateLimiter].
func WithHOTPRateLimiter(limiter RateLimiter) HOTPOption {
	return func(cfg *hotpConfig) error {
		return cfg.setRateLimiter(limiter)
	}
}
