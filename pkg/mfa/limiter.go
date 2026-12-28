package mfa

import (
	"context"
	"fmt"
)

// RateLimiter bounds how often codes can be tried.
//
// A six-digit code is one of a million, and several codes are valid at any
// moment, so a second factor is only as strong as the limit on guessing it.
// Attach a limiter with [WithTOTPRateLimiter], [WithHOTPRateLimiter] or
// [WithBackupRateLimiter] and every verification is wrapped as follows:
//
//  1. Allow is called. If it returns false or an error, the code is not
//     checked and the verification fails with [ErrMFARateLimited].
//  2. The code is checked.
//  3. Record is called with the outcome.
//
// A limit has to apply per account, and the methods are not told which
// account is being verified. There are two ways to tell them:
//
//   - Give each account its own limiter, built around the account's ID. That
//     fits [TOTP] and [HOTP], which are created per account anyway, from the
//     account's secret.
//   - Use one limiter that finds the account in the context passed to the
//     verification. A [BackupCodeManager] is normally shared by all accounts,
//     so its limiter has to work this way.
//
// A limiter that keeps a single count on a shared verifier limits everyone
// together: one account under attack locks all the others out, and any
// successful sign-in gives the attacker a fresh start.
//
// To enforce a limit on consecutive failures, count the attempt inside Allow
// and clear the count in Record when success is true. Counting failures in
// Record instead leaves a gap: requests that arrive together all pass Allow
// before any of them is recorded.
//
// The context given to a verification is passed to both methods; Record
// receives it without its cancellation. Implementations must be safe for
// concurrent use.
type RateLimiter interface {
	// Allow reports whether one more verification attempt may proceed. An
	// error means the limiter could not decide; the attempt is then refused.
	Allow(ctx context.Context) (bool, error)
	// Record is told how an attempt that Allow admitted ended: success is true
	// if the code was accepted. It is not called for refused attempts. A
	// limiter that cannot store the outcome should log it; there is no one to
	// return an error to, because the code has already been judged.
	//
	// ctx carries the values of the verification's context but is not
	// cancelled when the caller gives up, so that the outcome can still be
	// stored after a client has disconnected. Apply a timeout of your own.
	Record(ctx context.Context, success bool)
}

// RateLimiterFunc adapts a function to a [RateLimiter] that ignores outcomes.
//
// It suits limiters that only meter the rate of attempts, such as a token
// bucket. The bucket must be the account's own and must outlive the request;
// one created on the spot would never run empty:
//
//	bucket := buckets.For(userID) // a rate.Limiter kept per account
//	limiter := mfa.RateLimiterFunc(func(context.Context) (bool, error) {
//		return bucket.Allow(), nil
//	})
type RateLimiterFunc func(ctx context.Context) (bool, error)

// Allow calls f.
func (f RateLimiterFunc) Allow(ctx context.Context) (bool, error) {
	return f(ctx)
}

// Record does nothing.
func (RateLimiterFunc) Record(context.Context, bool) {}

// guard wraps a verification attempt in an optional [RateLimiter].
type guard struct {
	limiter RateLimiter
}

// admit asks the limiter whether an attempt may proceed. It fails closed: a
// limiter that errors refuses the attempt.
func (g guard) admit(ctx context.Context) error {
	if g.limiter == nil {
		return nil
	}

	allowed, err := g.limiter.Allow(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMFARateLimited, err)
	}

	if !allowed {
		return ErrMFARateLimited
	}

	return nil
}

// settle reports the outcome of an admitted attempt to the limiter.
//
// The limiter gets the caller's context without its cancellation. A client
// that disconnects while its code is being checked would otherwise leave the
// limiter unable to store what happened.
func (g guard) settle(ctx context.Context, err error) {
	if g.limiter != nil {
		g.limiter.Record(context.WithoutCancel(ctx), err == nil)
	}
}
