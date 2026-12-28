package mfa

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

var errLimiterBackend = errors.New("limiter backend unavailable")

// guardedAttempt is one way of spending a code through a rate limiter.
type guardedAttempt struct {
	name string
	// valid runs a verification that succeeds unless the limiter interferes.
	valid func(ctx context.Context, limiter RateLimiter) error
	// invalid runs a verification with a wrong code.
	invalid func(ctx context.Context, limiter RateLimiter) error
}

// guardedAttempts returns every verification entry point of the package.
func guardedAttempts(t *testing.T) []guardedAttempt {
	t.Helper()

	return []guardedAttempt{
		guardedTOTP(t),
		guardedHOTPVerify(t),
		guardedHOTPResync(t),
		guardedBackup(t),
	}
}

func guardedTOTP(t *testing.T) guardedAttempt {
	t.Helper()

	verify := func(ctx context.Context, limiter RateLimiter, code string) error {
		totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)), WithTOTPRateLimiter(limiter))
		_, err := totp.Verify(ctx, code, 0)

		return err
	}

	return guardedAttempt{
		name:    "TOTP.Verify",
		valid:   func(ctx context.Context, limiter RateLimiter) error { return verify(ctx, limiter, fixtureCode) },
		invalid: func(ctx context.Context, limiter RateLimiter) error { return verify(ctx, limiter, wrongCode) },
	}
}

func guardedHOTPVerify(t *testing.T) guardedAttempt {
	t.Helper()

	verify := func(ctx context.Context, limiter RateLimiter, code string) error {
		_, err := mustHOTP(t, rfcSecret(rfcKeySHA1), WithHOTPRateLimiter(limiter)).Verify(ctx, code, 0)

		return err
	}

	return guardedAttempt{
		name:    "HOTP.Verify",
		valid:   func(ctx context.Context, limiter RateLimiter) error { return verify(ctx, limiter, rfcCode0) },
		invalid: func(ctx context.Context, limiter RateLimiter) error { return verify(ctx, limiter, rfcCode9) },
	}
}

func guardedHOTPResync(t *testing.T) guardedAttempt {
	t.Helper()

	resync := func(ctx context.Context, limiter RateLimiter, second string) error {
		_, err := mustHOTP(t, rfcSecret(rfcKeySHA1), WithHOTPRateLimiter(limiter)).Resync(ctx, rfcCode0, second, 0)

		return err
	}

	return guardedAttempt{
		name:    "HOTP.Resync",
		valid:   func(ctx context.Context, limiter RateLimiter) error { return resync(ctx, limiter, rfcCode1) },
		invalid: func(ctx context.Context, limiter RateLimiter) error { return resync(ctx, limiter, rfcCode9) },
	}
}

func guardedBackup(t *testing.T) guardedAttempt {
	t.Helper()

	// One deterministic backup code, hashed with real bcrypt at its lowest cost.
	verify := func(ctx context.Context, limiter RateLimiter, code string) error {
		manager := fastManager(t, WithBackupCodeCount(1), WithBackupCodeReader(&countingReader{}), WithBackupRateLimiter(limiter))
		_, err := manager.Verify(ctx, code, mustGenerate(t, manager).Hashes)

		return err
	}

	return guardedAttempt{
		name:  "BackupCodeManager.Verify",
		valid: func(ctx context.Context, limiter RateLimiter) error { return verify(ctx, limiter, firstCountedCode) },
		invalid: func(ctx context.Context, limiter RateLimiter) error {
			return verify(ctx, limiter, mistyped(firstCountedCode))
		},
	}
}

func TestRateLimiterIsToldEveryOutcome(t *testing.T) {
	t.Parallel()

	for _, attempt := range guardedAttempts(t) {
		t.Run(attempt.name, func(t *testing.T) {
			t.Parallel()

			limiter := &recordingLimiter{}

			require.NoError(t, attempt.valid(t.Context(), limiter))
			require.ErrorIs(t, attempt.invalid(t.Context(), limiter), ErrMFAInvalidCode)

			allowed, outcomes := limiter.snapshot()
			require.Equal(t, 2, allowed, "Allow must be called once per attempt")
			require.Equal(t, []bool{true, false}, outcomes)
		})
	}
}

func TestRateLimiterDenialBlocksAValidCode(t *testing.T) {
	t.Parallel()

	for _, attempt := range guardedAttempts(t) {
		t.Run(attempt.name, func(t *testing.T) {
			t.Parallel()

			limiter := &recordingLimiter{deny: true}

			require.ErrorIs(t, attempt.valid(t.Context(), limiter), ErrMFARateLimited)

			allowed, outcomes := limiter.snapshot()
			require.Equal(t, 1, allowed)
			require.Empty(t, outcomes, "nothing was verified, so there is no outcome to report")
		})
	}
}

func TestRateLimiterFailureBlocksAValidCode(t *testing.T) {
	t.Parallel()

	for _, attempt := range guardedAttempts(t) {
		t.Run(attempt.name, func(t *testing.T) {
			t.Parallel()

			// The limiter says "allowed" but also reports an error: the error wins.
			limiter := &recordingLimiter{err: errLimiterBackend}

			err := attempt.valid(t.Context(), limiter)
			require.ErrorIs(t, err, ErrMFARateLimited)
			require.ErrorIs(t, err, errLimiterBackend, "the limiter's own error must stay reachable")

			_, outcomes := limiter.snapshot()
			require.Empty(t, outcomes, "nothing was verified, so there is no outcome to report")
		})
	}
}

func TestRateLimiterReceivesTheCallersContext(t *testing.T) {
	t.Parallel()

	type contextKey struct{}

	const requestID = "request-42"

	var seen []any

	limiter := RateLimiterFunc(func(ctx context.Context) (bool, error) {
		seen = append(seen, ctx.Value(contextKey{}))

		return true, nil
	})

	ctx := context.WithValue(t.Context(), contextKey{}, requestID)
	attempts := guardedAttempts(t)

	for _, attempt := range attempts {
		require.NoError(t, attempt.valid(ctx, limiter), attempt.name)
	}

	require.Equal(t, slices.Repeat([]any{requestID}, len(attempts)), seen)
}

func TestRateLimiterFuncThrottlesWithoutTrackingOutcomes(t *testing.T) {
	t.Parallel()

	budget := 2

	limiter := RateLimiterFunc(func(context.Context) (bool, error) {
		budget--

		return budget >= 0, nil
	})

	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)), WithTOTPRateLimiter(limiter))

	for range 2 {
		_, err := totp.Verify(t.Context(), wrongCode, 0)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
	}

	_, err := totp.Verify(t.Context(), fixtureCode, 0)
	require.ErrorIs(t, err, ErrMFARateLimited, "the budget is spent")
}

// lockoutLimiter locks after a number of consecutive failures, the policy most
// applications want for second factors. It reserves each attempt in Allow, so
// concurrent guesses cannot slip past the limit, and forgives on success.
type lockoutLimiter struct {
	mu          sync.Mutex
	maxFailures int
	pending     int
}

func (l *lockoutLimiter) Allow(context.Context) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.pending >= l.maxFailures {
		return false, nil
	}

	l.pending++

	return true, nil
}

func (l *lockoutLimiter) Record(_ context.Context, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if success {
		l.pending = 0
	}
}

func TestRateLimiterSupportsFailureLockout(t *testing.T) {
	t.Parallel()

	const maxFailures = 3

	limiter := &lockoutLimiter{maxFailures: maxFailures}
	totp := mustTOTP(t, testSecret, WithTOTPClock(fixedClock(fixtureUnix)), WithTOTPRateLimiter(limiter))

	// Two wrong guesses, then the right code: the success clears the count.
	for range maxFailures - 1 {
		_, err := totp.Verify(t.Context(), wrongCode, 0)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
	}

	_, err := totp.Verify(t.Context(), fixtureCode, 0)
	require.NoError(t, err, "the right code inside the limit")

	// Three wrong guesses in a row lock the account, even for the right code.
	for range maxFailures {
		_, err = totp.Verify(t.Context(), wrongCode, 0)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
	}

	_, err = totp.Verify(t.Context(), codeAfter, 0)
	require.ErrorIs(t, err, ErrMFARateLimited, "the right code after the lockout")
}

type accountContextKey struct{}

// accountIn returns the account stored in ctx, or "" if there is none.
func accountIn(ctx context.Context) string {
	account, ok := ctx.Value(accountContextKey{}).(string)
	if !ok {
		return ""
	}

	return account
}

// accountLimiter is a lockout limiter that finds the account in the context, so
// one instance can guard a verifier that every user shares.
type accountLimiter struct {
	mu          sync.Mutex
	maxFailures int
	pending     map[string]int
}

func (l *accountLimiter) Allow(ctx context.Context) (bool, error) {
	account := accountIn(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.pending[account] >= l.maxFailures {
		return false, nil
	}

	l.pending[account]++

	return true, nil
}

func (l *accountLimiter) Record(ctx context.Context, success bool) {
	account := accountIn(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()

	if success {
		l.pending[account] = 0
	}
}

func TestRateLimiterOnASharedManagerTellsAccountsApart(t *testing.T) {
	t.Parallel()

	const maxFailures = 3

	// One manager serves every user, so its limiter must tell users apart.
	limiter := &accountLimiter{maxFailures: maxFailures, pending: map[string]int{}}
	manager := fastManager(t, WithBackupCodeCount(1), WithBackupRateLimiter(limiter))

	alice := context.WithValue(t.Context(), accountContextKey{}, "alice")
	bob := context.WithValue(t.Context(), accountContextKey{}, "bob")

	aliceSet := mustGenerate(t, manager)
	bobSet := mustGenerate(t, manager)

	for range maxFailures {
		_, err := manager.Verify(alice, mistyped(aliceSet.Codes[0]), aliceSet.Hashes)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
	}

	// Guesses at Alice's account do not lock Bob out...
	_, err := manager.Verify(bob, bobSet.Codes[0], bobSet.Hashes)
	require.NoError(t, err)

	// ...and Bob signing in does not give the guesser a fresh start.
	_, err = manager.Verify(alice, aliceSet.Codes[0], aliceSet.Hashes)
	require.ErrorIs(t, err, ErrMFARateLimited)
}

// vanishingLimiter cancels the caller's context while the attempt is under way,
// as a client that disconnects would, and notes what Record is given afterwards.
type vanishingLimiter struct {
	cancel    context.CancelFunc
	recorded  bool
	recordErr error
	requestID any
}

func (l *vanishingLimiter) Allow(context.Context) (bool, error) {
	l.cancel()

	return true, nil
}

func (l *vanishingLimiter) Record(ctx context.Context, _ bool) {
	l.recorded = true
	l.recordErr = ctx.Err()
	l.requestID = ctx.Value(accountContextKey{})
}

func TestRateLimiterRecordOutlivesTheCaller(t *testing.T) {
	t.Parallel()

	for _, attempt := range guardedAttempts(t) {
		t.Run(attempt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), accountContextKey{}, "alice"))
			defer cancel()

			limiter := &vanishingLimiter{cancel: cancel}

			// The outcome does not matter here, only that it is reported.
			_ = attempt.valid(ctx, limiter) //nolint:errcheck

			require.True(t, limiter.recorded, "the outcome must be reported even though the caller is gone")
			require.NoError(t, limiter.recordErr, "Record must be able to store the outcome after the caller has gone")
			require.Equal(t, "alice", limiter.requestID, "Record still needs the values of the caller's context")
		})
	}
}
