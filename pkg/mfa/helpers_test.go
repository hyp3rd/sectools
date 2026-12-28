package mfa

import (
	"context"
	"encoding/base32"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	// testSecret is a 20-byte secret. The codes it is expected to produce were
	// captured from sectools v1.3.0, so that a change in behavior is caught.
	//nolint:gosec
	testSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" // cspell:disable-line

	// shortSecret is the 10-byte secret used throughout the Key Uri Format.
	//nolint:gosec
	shortSecret = "JBSWY3DPEHPK3PXP" // cspell:disable-line

	// The ASCII keys of RFC 4226 appendix D and RFC 6238 appendix B.
	rfcKeySHA1   = "12345678901234567890"
	rfcKeySHA256 = "12345678901234567890123456789012"
	rfcKeySHA512 = "1234567890123456789012345678901234567890123456789012345678901234"

	// The HOTP values for counters 0 to 9 from RFC 4226 appendix D.
	rfcCode0 = "755224"
	rfcCode1 = "287082"
	rfcCode2 = "359152"
	rfcCode3 = "969429"
	rfcCode4 = "338314"
	rfcCode5 = "254676"
	rfcCode6 = "287922"
	rfcCode7 = "162583"
	rfcCode8 = "399871"
	rfcCode9 = "520489"

	testIssuer  = "Acme"
	testAccount = "alice@example.com"

	// What the error for a rejected setting must mention.
	aboutDigits    = "digits"
	aboutAlgorithm = "algorithm"
	aboutSecret    = "secret"
	aboutPeriod    = "period"
	aboutLimiter   = "rate limiter"
)

// rfc4226Codes returns the RFC 4226 test values, indexed by counter.
func rfc4226Codes() []string {
	return []string{
		rfcCode0, rfcCode1, rfcCode2, rfcCode3, rfcCode4,
		rfcCode5, rfcCode6, rfcCode7, rfcCode8, rfcCode9,
	}
}

// rfcSecret returns the base32 form of an ASCII key from the RFC appendices.
func rfcSecret(ascii string) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(ascii))
}

// fixedClock returns a clock pinned to the given Unix time.
func fixedClock(unix int64) func() time.Time {
	return func() time.Time {
		return time.Unix(unix, 0)
	}
}

// requireConfigError asserts that err reports a rejected setting and says
// which one.
func requireConfigError(t *testing.T, err, want error, mention string) {
	t.Helper()

	require.ErrorIs(t, err, want)
	require.ErrorContains(t, err, mention, "the error must say which setting is wrong")
}

func mustHOTP(t *testing.T, secret string, opts ...HOTPOption) *HOTP {
	t.Helper()

	hotp, err := NewHOTP(secret, opts...)
	require.NoError(t, err)

	return hotp
}

func mustTOTP(t *testing.T, secret string, opts ...TOTPOption) *TOTP {
	t.Helper()

	totp, err := NewTOTP(secret, opts...)
	require.NoError(t, err)

	return totp
}

// recordingLimiter is a RateLimiter that records how it was used.
type recordingLimiter struct {
	mu       sync.Mutex
	deny     bool
	err      error
	allowed  int
	outcomes []bool
}

func (l *recordingLimiter) Allow(context.Context) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.allowed++

	return !l.deny, l.err
}

func (l *recordingLimiter) Record(_ context.Context, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.outcomes = append(l.outcomes, success)
}

func (l *recordingLimiter) snapshot() (int, []bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.allowed, append([]bool(nil), l.outcomes...)
}
