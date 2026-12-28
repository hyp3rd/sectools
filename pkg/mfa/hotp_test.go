package mfa

import (
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHOTPGenerateMatchesRFC4226(t *testing.T) {
	t.Parallel()

	hotp := mustHOTP(t, rfcSecret(rfcKeySHA1))

	for counter, want := range rfc4226Codes() {
		assert.Equal(t, want, hotp.Generate(uint64(counter)), "counter %d", counter)
	}
}

func TestHOTPGenerateSupportsEveryAlgorithm(t *testing.T) {
	t.Parallel()

	// RFC 6238 appendix B, with each test time expressed as its 30-second counter.
	tests := []struct {
		name      string
		key       string
		algorithm Algorithm
		counter   uint64
		want      string
	}{
		{"sha1", rfcKeySHA1, AlgorithmSHA1, 1, "94287082"},
		{"sha256", rfcKeySHA256, AlgorithmSHA256, 1, "46119246"},
		{"sha512", rfcKeySHA512, AlgorithmSHA512, 1, "90693936"},
		{"sha1 keeps the leading zero", rfcKeySHA1, AlgorithmSHA1, 37037036, "07081804"},
		{"sha256 large counter", rfcKeySHA256, AlgorithmSHA256, 666666666, "77737706"},
		{"sha512 large counter", rfcKeySHA512, AlgorithmSHA512, 666666666, "47863826"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hotp := mustHOTP(t, rfcSecret(tt.key), WithHOTPAlgorithm(tt.algorithm), WithHOTPDigits(DigitsEight))

			require.Equal(t, tt.want, hotp.Generate(tt.counter))
		})
	}
}

func TestHOTPGenerateMatchesV130(t *testing.T) {
	t.Parallel()

	// Captured from sectools v1.3.0 for testSecret, counters 0 to 9.
	want := []string{
		"702218", "503347", "946038", "111507", "419533",
		"523004", "857238", "905357", "639393", "595232",
	}

	hotp := mustHOTP(t, testSecret)

	for counter, code := range want {
		assert.Equal(t, code, hotp.Generate(uint64(counter)), "counter %d", counter)
	}
}

type hotpVerifyCase struct {
	name     string
	opts     []HOTPOption
	code     string
	counter  uint64
	wantNext uint64
	wantErr  error
}

func hotpVerifyCases() []hotpVerifyCase {
	return []hotpVerifyCase{
		{name: "code for the stored counter", code: rfcCode0, counter: 0, wantNext: 1},
		{name: "code at the edge of the default look-ahead", code: rfcCode3, counter: 0, wantNext: 4},
		{name: "code just past the default look-ahead", code: rfcCode4, counter: 0, wantNext: 0, wantErr: ErrMFAInvalidCode},
		{
			name: "look-ahead disabled", opts: []HOTPOption{WithHOTPWindow(0)},
			code: rfcCode1, counter: 0, wantNext: 0, wantErr: ErrMFAInvalidCode,
		},
		{name: "look-ahead widened", opts: []HOTPOption{WithHOTPWindow(9)}, code: rfcCode9, counter: 0, wantNext: 10},
		{name: "code for an already used counter", code: rfcCode0, counter: 1, wantNext: 1, wantErr: ErrMFAInvalidCode},
		{name: "spaces and hyphens are ignored", code: " 755-224 ", counter: 0, wantNext: 1},
		{name: "too few digits", code: "75522", counter: 5, wantNext: 5, wantErr: ErrMFAInvalidCode},
		{name: "too many digits", code: "7552240", counter: 5, wantNext: 5, wantErr: ErrMFAInvalidCode},
		{name: "letter in the code", code: "75522a", counter: 5, wantNext: 5, wantErr: ErrMFAInvalidCode},
		{name: "empty input", code: "", counter: 5, wantNext: 5, wantErr: ErrMFAInvalidCode},
		{name: "full-width digits", code: "７５５２２４", counter: 0, wantNext: 0, wantErr: ErrMFAInvalidCode},
		{
			name: "oversized input", code: strings.Repeat(" ", 4096) + rfcCode0,
			counter: 0, wantNext: 0, wantErr: ErrMFAInvalidCode,
		},
	}
}

func TestHOTPVerify(t *testing.T) {
	t.Parallel()

	for _, tt := range hotpVerifyCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hotp := mustHOTP(t, rfcSecret(rfcKeySHA1), tt.opts...)

			next, err := hotp.Verify(t.Context(), tt.code, tt.counter)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantNext, next)
		})
	}
}

func TestHOTPVerifyAtCounterLimit(t *testing.T) {
	t.Parallel()

	const (
		last      = uint64(math.MaxUint64)
		lastSpent = last - 1
	)

	hotp := mustHOTP(t, testSecret)

	tests := []struct {
		name     string
		code     string
		counter  uint64
		wantNext uint64
		wantErr  error
	}{
		{"the last usable counter advances to the maximum", hotp.Generate(lastSpent), lastSpent, last, nil},
		{"the look-ahead never reaches a counter that cannot advance", hotp.Generate(last), lastSpent, lastSpent, ErrMFAInvalidCode},
		{"an exhausted counter never wraps to zero", hotp.Generate(last), last, last, ErrMFAInvalidCounter},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			next, err := hotp.Verify(t.Context(), tt.code, tt.counter)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantNext, next)
		})
	}
}

type hotpResyncCase struct {
	name     string
	opts     []HOTPOption
	first    string
	second   string
	counter  uint64
	wantNext uint64
	wantErr  error
}

func hotpResyncCases() []hotpResyncCase {
	return []hotpResyncCase{
		{name: "two consecutive codes ahead of the counter", first: rfcCode7, second: rfcCode8, wantNext: 9},
		{name: "consecutive codes at the stored counter", first: rfcCode0, second: rfcCode1, wantNext: 2},
		{name: "codes that are not consecutive", first: rfcCode7, second: rfcCode9, wantErr: ErrMFAInvalidCode},
		{name: "consecutive codes in the wrong order", first: rfcCode8, second: rfcCode7, wantErr: ErrMFAInvalidCode},
		{name: "first code repeated", first: rfcCode7, second: rfcCode7, wantErr: ErrMFAInvalidCode},
		{
			name: "codes beyond the resync window", opts: []HOTPOption{WithHOTPResyncWindow(3)},
			first: rfcCode7, second: rfcCode8, wantErr: ErrMFAInvalidCode,
		},
		{
			name: "codes at the edge of the resync window", opts: []HOTPOption{WithHOTPResyncWindow(7)},
			first: rfcCode7, second: rfcCode8, wantNext: 9,
		},
		{name: "malformed first code", first: "16258", second: rfcCode8, counter: 3, wantNext: 3, wantErr: ErrMFAInvalidCode},
		{name: "malformed second code", first: rfcCode7, second: "39987x", counter: 3, wantNext: 3, wantErr: ErrMFAInvalidCode},
	}
}

func TestHOTPResync(t *testing.T) {
	t.Parallel()

	for _, tt := range hotpResyncCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hotp := mustHOTP(t, rfcSecret(rfcKeySHA1), tt.opts...)

			next, err := hotp.Resync(t.Context(), tt.first, tt.second, tt.counter)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantNext, next)
		})
	}
}

func TestHOTPResyncAtCounterLimit(t *testing.T) {
	t.Parallel()

	const (
		last       = uint64(math.MaxUint64)
		lastPair   = last - 2
		noRoomLeft = last - 1
	)

	hotp := mustHOTP(t, testSecret)

	next, err := hotp.Resync(t.Context(), hotp.Generate(lastPair), hotp.Generate(lastPair+1), lastPair)
	require.NoError(t, err)
	require.Equal(t, last, next)

	// Two codes need two counters and a third to advance to.
	next, err = hotp.Resync(t.Context(), hotp.Generate(noRoomLeft), hotp.Generate(last), noRoomLeft)
	require.ErrorIs(t, err, ErrMFAInvalidCounter)
	require.Equal(t, noRoomLeft, next)
}

func TestNewHOTPRejectsInvalidOptions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		opt     HOTPOption
		mention string
	}{
		{"seven-digit codes", WithHOTPDigits(Digits(7)), aboutDigits},
		{"zero-digit codes", WithHOTPDigits(Digits(0)), aboutDigits},
		{"unknown algorithm", WithHOTPAlgorithm(Algorithm(3)), aboutAlgorithm},
		{"negative algorithm", WithHOTPAlgorithm(Algorithm(-1)), aboutAlgorithm},
		{"look-ahead too large", WithHOTPWindow(11), "look-ahead"},
		{"resync window too large", WithHOTPResyncWindow(21), "resync"},
		{"minimum secret too small", WithHOTPSecretMinBytes(9), aboutSecret},
		{"minimum secret too large", WithHOTPSecretMinBytes(65), aboutSecret},
		{"nil HOTP rate limiter", WithHOTPRateLimiter(nil), aboutLimiter},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewHOTP(testSecret, tt.opt)
			requireConfigError(t, err, ErrInvalidMFAConfig, tt.mention)
		})
	}
}

func TestNewHOTPAcceptsBoundaryOptions(t *testing.T) {
	t.Parallel()

	_, err := NewHOTP(
		testSecret,
		nil,
		WithHOTPWindow(10),
		WithHOTPResyncWindow(20),
		WithHOTPSecretMinBytes(20),
	)
	require.NoError(t, err)
}

type secretCase struct {
	name    string
	secret  string
	opts    []HOTPOption
	wantErr error
}

func secretCases() []secretCase {
	// 15, 16, 64 and 65 bytes of key material.
	secret15 := rfcSecret(rfcKeySHA1[:15])
	secret16 := rfcSecret(rfcKeySHA1[:16])
	secret64 := rfcSecret(rfcKeySHA512)
	secret65 := rfcSecret(rfcKeySHA512 + "5")

	return []secretCase{
		{name: "nothing", secret: "", wantErr: ErrMFAInvalidSecret},
		{name: "only separators", secret: " - = ", wantErr: ErrMFAInvalidSecret},
		{name: "not base32", secret: testSecret[:31] + "1", wantErr: ErrMFAInvalidSecret},
		{name: "non-ASCII lookalike", secret: "JBſWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", wantErr: ErrMFAInvalidSecret}, //nolint:gosec
		// encoding/base32 silently drops a trailing group of 1, 3 or 6
		// characters, which no byte string encodes to. Such a secret has lost
		// or gained characters and must be rejected, not read as another key.
		{name: "one stray character", secret: testSecret + "A", wantErr: ErrMFAInvalidSecret},
		{name: "three stray characters", secret: testSecret + "AAA", wantErr: ErrMFAInvalidSecret},
		{name: "six stray characters", secret: testSecret + "AAAAAA", wantErr: ErrMFAInvalidSecret},
		{name: "two extra characters are one more byte", secret: testSecret + "AA"},
		{name: "one byte under the default minimum", secret: secret15, wantErr: ErrMFASecretTooShort},
		{name: "exactly the default minimum", secret: secret16},
		{name: "legacy 10-byte secret needs an opt-in", secret: shortSecret, wantErr: ErrMFASecretTooShort},
		{name: "legacy 10-byte secret with the opt-in", secret: shortSecret, opts: []HOTPOption{WithHOTPSecretMinBytes(10)}},
		{name: "raised minimum", secret: testSecret, opts: []HOTPOption{WithHOTPSecretMinBytes(21)}, wantErr: ErrMFASecretTooShort},
		{name: "largest accepted secret", secret: secret64},
		{name: "one byte over the maximum", secret: secret65, wantErr: ErrMFASecretTooLong},
		{name: "absurdly long input", secret: strings.Repeat("A", 1<<16), wantErr: ErrMFASecretTooLong},
		// The bound is on the text as given, so padding a valid secret with
		// separators does not get around it.
		{name: "valid secret buried in separators", secret: strings.Repeat(" ", 300) + testSecret, wantErr: ErrMFASecretTooLong},
	}
}

func TestNewHOTPSecretValidation(t *testing.T) {
	t.Parallel()

	for _, tt := range secretCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewHOTP(tt.secret, tt.opts...)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestNewHOTPNormalizesSecret(t *testing.T) {
	t.Parallel()

	// Every spelling below is the RFC 4226 key.
	spellings := []string{
		"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",        // cspell:disable-line
		"gezdgnbvgy3tqojqgezdgnbvgy3tqojq",        // cspell:disable-line
		"GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ", // cspell:disable-line
		"GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ", // cspell:disable-line
		"  GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n",    // cspell:disable-line
	}

	for _, secret := range spellings {
		assert.Equal(t, rfcCode0, mustHOTP(t, secret).Generate(0), "secret %q", secret)
	}

	// A 16-byte secret needs padding in strict base32; both forms are one key.
	bare := rfcSecret(rfcKeySHA1[:16])
	padded := bare + "======"

	require.Equal(t, mustHOTP(t, bare).Generate(42), mustHOTP(t, padded).Generate(42))
}

func TestNewHOTPErrorDoesNotLeakSecret(t *testing.T) {
	t.Parallel()

	//nolint:gosec
	const invalid = "SUPERSECRETVALUE1SUPERSECRETVALUE" // cspell:disable-line

	_, err := NewHOTP(invalid)
	require.ErrorIs(t, err, ErrMFAInvalidSecret)
	require.NotContains(t, err.Error(), "SUPERSECRET") // cspell:disable-line
}

func TestAlgorithmString(t *testing.T) {
	t.Parallel()

	tests := map[Algorithm]string{
		AlgorithmSHA1:   "SHA1",
		AlgorithmSHA256: "SHA256",
		AlgorithmSHA512: "SHA512",
		Algorithm(3):    "Algorithm(3)",
	}

	for algorithm, want := range tests {
		assert.Equal(t, want, algorithm.String())
	}
}

func TestAlgorithmAndDigitsKeepPersistedValues(t *testing.T) {
	t.Parallel()

	// Callers may have stored these numbers next to a secret. They were 0, 1, 2
	// and 6, 8 in v1.3.0 and must keep meaning the same thing.
	require.Equal(t, []Algorithm{0, 1, 2}, []Algorithm{AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512})
	require.Equal(t, []Digits{6, 8}, []Digits{DigitsSix, DigitsEight})
}

// For testSecret, counters hotpCollision and hotpCollision+1 happen to produce
// the same code. The counters on either side produce different ones.
const (
	hotpCollision     = uint64(473597)
	hotpCollisionCode = "519179"
)

func TestHOTPVerifyBurnsEveryCounterACodeMatches(t *testing.T) {
	t.Parallel()

	// Accepting the code for the lower counter alone would leave it valid for
	// the higher one, so it could be used twice.
	hotp := mustHOTP(t, testSecret)

	tests := []struct {
		name     string
		counter  uint64
		wantNext uint64
		wantErr  error
	}{
		{"both counters lie ahead", hotpCollision - 1, hotpCollision + 2, nil},
		{"stored counter is the lower one", hotpCollision, hotpCollision + 2, nil},
		{"stored counter is the higher one", hotpCollision + 1, hotpCollision + 2, nil},
		{"both counters are spent", hotpCollision + 2, hotpCollision + 2, ErrMFAInvalidCode},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			next, err := hotp.Verify(t.Context(), hotpCollisionCode, tt.counter)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantNext, next)
		})
	}
}

func TestHOTPVerifyRejectsSecondUse(t *testing.T) {
	t.Parallel()

	// The flow every caller is expected to implement: feed the counter returned
	// by one verification into the next. No code may get through it twice.
	hotp := mustHOTP(t, testSecret)

	for _, start := range []uint64{0, 7, hotpCollision - 3, hotpCollision} {
		code := hotp.Generate(start)

		next, err := hotp.Verify(t.Context(), code, start)
		require.NoError(t, err)

		_, err = hotp.Verify(t.Context(), code, next)
		require.ErrorIs(t, err, ErrMFAInvalidCode, "second use of the code for counter %d", start)
	}
}
