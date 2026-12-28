package mfa

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// fixtureUnix is 2024-01-02 15:04:05 UTC, which falls in 30-second step
	// fixtureStep. The codes around it were captured from sectools v1.3.0.
	fixtureUnix = int64(1704207845)
	fixtureStep = uint64(56806928)
	fixtureCode = "365854"

	// codeBefore and codeAfter belong to the steps next to fixtureStep, and
	// wrongCode to none of the three.
	codeBefore = "886524"
	codeAfter  = "712973"
	wrongCode  = "365855"

	// For testSecret, steps collisionStep and collisionStep+1 happen to produce
	// the same code. collisionUnix falls in the lower of the two.
	collisionUnix = int64(1700047025)
	collisionStep = uint64(56668234)
	collisionCode = "065554"

	// stepSeconds is the default period.
	stepSeconds = 30
)

type rfc6238Vector struct {
	unix      int64
	algorithm Algorithm
	want      string
}

// rfc6238Vectors returns the test vectors of RFC 6238 appendix B.
func rfc6238Vectors() []rfc6238Vector {
	return []rfc6238Vector{
		{59, AlgorithmSHA1, "94287082"},
		{59, AlgorithmSHA256, "46119246"},
		{59, AlgorithmSHA512, "90693936"},
		{1111111109, AlgorithmSHA1, "07081804"},
		{1111111109, AlgorithmSHA256, "68084774"},
		{1111111109, AlgorithmSHA512, "25091201"},
		{1111111111, AlgorithmSHA1, "14050471"},
		{1111111111, AlgorithmSHA256, "67062674"},
		{1111111111, AlgorithmSHA512, "99943326"},
		{1234567890, AlgorithmSHA1, "89005924"},
		{1234567890, AlgorithmSHA256, "91819424"},
		{1234567890, AlgorithmSHA512, "93441116"},
		{2000000000, AlgorithmSHA1, "69279037"},
		{2000000000, AlgorithmSHA256, "90698825"},
		{2000000000, AlgorithmSHA512, "38618901"},
		{20000000000, AlgorithmSHA1, "65353130"},
		{20000000000, AlgorithmSHA256, "77737706"},
		{20000000000, AlgorithmSHA512, "47863826"},
	}
}

func TestTOTPGenerateMatchesRFC6238(t *testing.T) {
	t.Parallel()

	keys := map[Algorithm]string{
		AlgorithmSHA1:   rfcKeySHA1,
		AlgorithmSHA256: rfcKeySHA256,
		AlgorithmSHA512: rfcKeySHA512,
	}

	for _, vector := range rfc6238Vectors() {
		totp := mustTOTP(
			t,
			rfcSecret(keys[vector.algorithm]),
			WithTOTPAlgorithm(vector.algorithm),
			WithTOTPDigits(DigitsEight),
			WithTOTPClock(fixedClock(vector.unix)),
		)

		got, err := totp.Generate()
		require.NoError(t, err)
		assert.Equal(t, vector.want, got, "%s at %d", vector.algorithm, vector.unix)
	}
}

func TestTOTPGenerateMatchesV130(t *testing.T) {
	t.Parallel()

	// Captured from sectools v1.3.0 for testSecret at fixtureUnix.
	tests := []struct {
		name string
		opts []TOTPOption
		want string
	}{
		{"defaults", nil, fixtureCode},
		{"sha256 with eight digits", []TOTPOption{WithTOTPAlgorithm(AlgorithmSHA256), WithTOTPDigits(DigitsEight)}, "19863293"},
		{
			"sha512 with eight digits and a one-minute period",
			[]TOTPOption{WithTOTPAlgorithm(AlgorithmSHA512), WithTOTPDigits(DigitsEight), WithTOTPPeriod(time.Minute)},
			"22468020",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			totp := mustTOTP(t, testSecret, append(tt.opts, WithTOTPClock(fixedClock(fixtureUnix)))...)

			got, err := totp.Generate()
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

type totpVerifyCase struct {
	name     string
	unix     int64
	opts     []TOTPOption
	code     string
	lastStep uint64
	wantStep uint64
	wantErr  error
}

// totpSkewCases covers where in time a code is accepted.
func totpSkewCases() []totpVerifyCase {
	return []totpVerifyCase{
		{name: "code for the current step", unix: fixtureUnix, code: fixtureCode, wantStep: fixtureStep},
		{name: "first second of the step", unix: fixtureUnix - 5, code: fixtureCode, wantStep: fixtureStep},
		{name: "last second of the step", unix: fixtureUnix + 24, code: fixtureCode, wantStep: fixtureStep},
		{name: "one step late is within the default skew", unix: fixtureUnix + stepSeconds, code: fixtureCode, wantStep: fixtureStep},
		{name: "one step early is within the default skew", unix: fixtureUnix - stepSeconds, code: fixtureCode, wantStep: fixtureStep},
		{
			name:    "two steps late is outside the default skew",
			unix:    fixtureUnix + 2*stepSeconds,
			code:    fixtureCode,
			wantErr: ErrMFAInvalidCode,
		},
		{
			name:    "two steps early is outside the default skew",
			unix:    fixtureUnix - 2*stepSeconds,
			code:    fixtureCode,
			wantErr: ErrMFAInvalidCode,
		},
		{
			name: "two steps late with a skew of two", unix: fixtureUnix + 2*stepSeconds,
			opts: []TOTPOption{WithTOTPAllowedSkew(2)}, code: fixtureCode, wantStep: fixtureStep,
		},
		{
			name: "one step late with no skew", unix: fixtureUnix + stepSeconds,
			opts: []TOTPOption{WithTOTPAllowedSkew(0)}, code: fixtureCode, wantErr: ErrMFAInvalidCode,
		},
		{
			name: "current step with no skew", unix: fixtureUnix,
			opts: []TOTPOption{WithTOTPAllowedSkew(0)}, code: fixtureCode, wantStep: fixtureStep,
		},
	}
}

// totpReplayCases covers which steps are still acceptable after an earlier
// verification.
func totpReplayCases() []totpVerifyCase {
	return []totpVerifyCase{
		{name: "an older step was accepted before", unix: fixtureUnix, code: fixtureCode, lastStep: fixtureStep - 1, wantStep: fixtureStep},
		{
			name: "the same step was accepted before", unix: fixtureUnix, code: fixtureCode,
			lastStep: fixtureStep, wantStep: fixtureStep, wantErr: ErrMFACodeReused,
		},
		{
			name: "a newer step was accepted before", unix: fixtureUnix, code: fixtureCode,
			lastStep: fixtureStep + 1, wantStep: fixtureStep + 1, wantErr: ErrMFACodeReused,
		},
		{
			name: "previous code after the current one was accepted", unix: fixtureUnix, code: codeBefore,
			lastStep: fixtureStep, wantStep: fixtureStep, wantErr: ErrMFACodeReused,
		},
		{
			name: "next code after the current one was accepted", unix: fixtureUnix, code: codeAfter,
			lastStep: fixtureStep, wantStep: fixtureStep + 1,
		},
	}
}

// totpInputCases covers what is accepted as the text of a code.
func totpInputCases() []totpVerifyCase {
	return []totpVerifyCase{
		{name: "wrong code", unix: fixtureUnix, code: wrongCode, wantErr: ErrMFAInvalidCode},
		{
			name:     "wrong code keeps the last step",
			unix:     fixtureUnix,
			code:     wrongCode,
			lastStep: 77,
			wantStep: 77,
			wantErr:  ErrMFAInvalidCode,
		},
		{name: "spaces and hyphens are ignored", unix: fixtureUnix, code: " 365 854\n", wantStep: fixtureStep},
		{name: "too few digits", unix: fixtureUnix, code: "36585", lastStep: 5, wantStep: 5, wantErr: ErrMFAInvalidCode},
		{name: "too many digits", unix: fixtureUnix, code: "3658540", lastStep: 5, wantStep: 5, wantErr: ErrMFAInvalidCode},
		{name: "letter in the code", unix: fixtureUnix, code: "36585a", lastStep: 5, wantStep: 5, wantErr: ErrMFAInvalidCode},
		{name: "no code at all", unix: fixtureUnix, code: "", lastStep: 5, wantStep: 5, wantErr: ErrMFAInvalidCode},
	}
}

func runTOTPVerifyCases(t *testing.T, cases []totpVerifyCase) {
	t.Helper()

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			totp := mustTOTP(t, testSecret, append(tt.opts, WithTOTPClock(fixedClock(tt.unix)))...)

			step, err := totp.Verify(t.Context(), tt.code, tt.lastStep)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantStep, step)
		})
	}
}

func TestTOTPVerifyAllowsClockSkew(t *testing.T) {
	t.Parallel()

	runTOTPVerifyCases(t, totpSkewCases())
}

func TestTOTPVerifyAcceptsOnlyLaterSteps(t *testing.T) {
	t.Parallel()

	runTOTPVerifyCases(t, totpReplayCases())
}

func TestTOTPVerifyChecksTheCodeText(t *testing.T) {
	t.Parallel()

	runTOTPVerifyCases(t, totpInputCases())
}

func TestTOTPVerifyReportsReplayAsInvalidCode(t *testing.T) {
	t.Parallel()

	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)))

	// A replay matches both errors, so callers that only know the general one
	// still deny it.
	_, err := totp.Verify(t.Context(), fixtureCode, fixtureStep)
	require.ErrorIs(t, err, ErrMFACodeReused)
	require.ErrorIs(t, err, ErrMFAInvalidCode)

	_, err = totp.Verify(t.Context(), wrongCode, fixtureStep)
	require.ErrorIs(t, err, ErrMFAInvalidCode)
	require.NotErrorIs(t, err, ErrMFACodeReused, "a wrong code is not a replay")
}

func TestTOTPVerifyRejectsSecondUse(t *testing.T) {
	t.Parallel()

	// The flow every caller is expected to implement: feed the step returned
	// by one verification into the next.
	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)))

	step, err := totp.Verify(t.Context(), fixtureCode, 0)
	require.NoError(t, err)

	_, err = totp.Verify(t.Context(), fixtureCode, step)
	require.ErrorIs(t, err, ErrMFACodeReused)
}

func TestTOTPVerifyBurnsEveryStepACodeMatches(t *testing.T) {
	t.Parallel()

	// collisionCode is valid for two adjacent steps. Accepting it for the lower
	// one would leave it valid for the higher one, so it could be used twice.
	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(collisionUnix)))

	tests := []struct {
		name     string
		lastStep uint64
		wantStep uint64
		wantErr  error
	}{
		{"nothing accepted yet", 0, collisionStep + 1, nil},
		{"lower step already accepted", collisionStep, collisionStep + 1, nil},
		{"both steps already accepted", collisionStep + 1, collisionStep + 1, ErrMFACodeReused},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			step, err := totp.Verify(t.Context(), collisionCode, tt.lastStep)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantStep, step)
		})
	}
}

func TestTOTPRejectsClockBeforeEpoch(t *testing.T) {
	t.Parallel()

	const lastStep = uint64(7)

	// -1 is the interesting value: integer division would round it to step 0.
	for _, unix := range []int64{-1, -45, -fixtureUnix} {
		totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(unix)))

		_, err := totp.Generate()
		require.ErrorIs(t, err, ErrMFAInvalidTime, "Generate at %d", unix)

		step, err := totp.Verify(t.Context(), fixtureCode, lastStep)
		require.ErrorIs(t, err, ErrMFAInvalidTime, "Verify at %d", unix)
		require.Equal(t, lastStep, step)
	}
}

func TestTOTPAtEpoch(t *testing.T) {
	t.Parallel()

	// RFC 6238 defines step 0 for the first period after the epoch, and the
	// skew window must not reach below it.
	totp := mustTOTP(t, rfcSecret(rfcKeySHA1), WithTOTPClock(fixedClock(0)))

	got, err := totp.Generate()
	require.NoError(t, err)
	require.Equal(t, rfcCode0, got)

	step, err := totp.Verify(t.Context(), rfcCode1, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(1), step)

	// "One step before step 0" must not wrap around to the largest step: a
	// code accepted for it would be reported as that step, and storing it
	// would lock the account out for good.
	wrapped := mustHOTP(t, rfcSecret(rfcKeySHA1)).Generate(math.MaxUint64)
	require.NotContains(t, []string{rfcCode0, rfcCode1}, wrapped)

	step, err = totp.Verify(t.Context(), wrapped, 0)
	require.ErrorIs(t, err, ErrMFAInvalidCode)
	require.Zero(t, step)
}

func TestNewTOTPRejectsInvalidOptions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		opt     TOTPOption
		mention string
	}{
		{"seven digits", WithTOTPDigits(Digits(7)), aboutDigits},
		{"unknown algorithm", WithTOTPAlgorithm(Algorithm(3)), aboutAlgorithm},
		{"period too short", WithTOTPPeriod(14 * time.Second), aboutPeriod},
		{"period too long", WithTOTPPeriod(5*time.Minute + time.Second), aboutPeriod},
		{"period with a fraction of a second", WithTOTPPeriod(30*time.Second + time.Millisecond), aboutPeriod},
		{"negative period", WithTOTPPeriod(-30 * time.Second), aboutPeriod},
		{"skew too large", WithTOTPAllowedSkew(4), "skew"},
		{"minimum secret too small", WithTOTPSecretMinBytes(9), aboutSecret},
		{"minimum secret too large", WithTOTPSecretMinBytes(65), aboutSecret},
		{"no clock", WithTOTPClock(nil), "clock"},
		{"nil TOTP rate limiter", WithTOTPRateLimiter(nil), aboutLimiter},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewTOTP(testSecret, tt.opt)
			requireConfigError(t, err, ErrInvalidMFAConfig, tt.mention)
		})
	}
}

func TestNewTOTPAcceptsBoundaryOptions(t *testing.T) {
	t.Parallel()

	for _, opt := range []TOTPOption{
		nil,
		WithTOTPPeriod(15 * time.Second),
		WithTOTPPeriod(5 * time.Minute),
		WithTOTPAllowedSkew(3),
		WithTOTPSecretMinBytes(20),
	} {
		_, err := NewTOTP(testSecret, opt)
		require.NoError(t, err)
	}
}

func TestNewTOTPValidatesSecret(t *testing.T) {
	t.Parallel()

	_, err := NewTOTP(shortSecret)
	require.ErrorIs(t, err, ErrMFASecretTooShort)

	_, err = NewTOTP(shortSecret, WithTOTPSecretMinBytes(10))
	require.NoError(t, err)
}

func TestTOTPUsesTheSystemClockByDefault(t *testing.T) {
	t.Parallel()

	totp := mustTOTP(t, testSecret)

	code, err := totp.Generate()
	require.NoError(t, err)

	step, err := totp.Verify(t.Context(), code, 0)
	require.NoError(t, err)

	// The code was generated a moment ago, so it belongs to the current step
	// or, if the period just rolled over, to the one before.
	//nolint:gosec
	current := uint64(time.Now().Unix()) / stepSeconds
	require.Contains(t, []uint64{current - 1, current}, step)
}

func TestTOTPConcurrentUse(t *testing.T) {
	t.Parallel()

	// Run with -race: a verifier is documented as safe for concurrent use.
	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)))

	const (
		workers  = 16
		attempts = 50
	)

	steps := make(chan uint64, workers*attempts)
	failures := make(chan error, workers*attempts)

	var group sync.WaitGroup

	for range workers {
		group.Go(func() {
			for range attempts {
				step, err := totp.Verify(t.Context(), fixtureCode, 0)

				steps <- step

				failures <- err
			}
		})
	}

	group.Wait()
	close(steps)
	close(failures)

	for err := range failures {
		require.NoError(t, err)
	}

	for step := range steps {
		require.Equal(t, fixtureStep, step)
	}
}
