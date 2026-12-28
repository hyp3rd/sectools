package mfa_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"slices"
	"sync"
	"time"

	"github.com/hyp3rd/sectools/pkg/mfa"
)

// exampleSecret is a 20-byte secret, in the base32 form authenticator apps use.
//
//nolint:gosec
const exampleSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" // cspell:disable-line

// exampleClock pins the time so that the examples always see the same codes.
// Real code leaves the clock alone.
func exampleClock() time.Time {
	return time.Date(2024, time.January, 2, 15, 4, 5, 0, time.UTC)
}

// The life of a TOTP second factor: enrolling a user, accepting a code, and
// refusing the same code when it is sent again.
func Example() {
	ctx := context.Background()

	// Enrollment. Show the key to the user's authenticator app as a QR code
	// (key.Image) and store key.Secret(), encrypted, with the account.
	key, err := mfa.GenerateTOTPKey("Acme", "alice@example.com")
	if err != nil {
		panic(err)
	}

	// The app now displays a code. A second verifier stands in for it here.
	app, err := key.TOTP()
	if err != nil {
		panic(err)
	}

	code, err := app.Generate()
	if err != nil {
		panic(err)
	}

	// Verification. The last accepted step is 0: no code was accepted yet.
	totp, err := mfa.NewTOTP(key.Secret())
	if err != nil {
		panic(err)
	}

	step, err := totp.Verify(ctx, code, 0)
	fmt.Println("first use accepted:", err == nil)

	// Store step with the account. Passing it to the next verification is
	// what makes every code single-use.
	_, err = totp.Verify(ctx, code, step)
	fmt.Println("second use refused:", errors.Is(err, mfa.ErrMFACodeReused))

	// Output:
	// first use accepted: true
	// second use refused: true
}

func ExampleTOTP_Verify() {
	totp, err := mfa.NewTOTP(exampleSecret, mfa.WithTOTPClock(exampleClock))
	if err != nil {
		panic(err)
	}

	// Loaded from storage; 0 for a user who has not used a code yet.
	var lastStep uint64

	// Users may type the code the way their app displays it.
	lastStep, err = totp.Verify(context.Background(), "365 854", lastStep)
	fmt.Println(lastStep, err)

	// The same code again, as someone who observed it would send it.
	_, err = totp.Verify(context.Background(), "365854", lastStep)
	fmt.Println(errors.Is(err, mfa.ErrMFAInvalidCode), errors.Is(err, mfa.ErrMFACodeReused))

	// Output:
	// 56806928 <nil>
	// true true
}

func ExampleHOTP_Verify() {
	// The test secret of RFC 4226.
	hotp, err := mfa.NewHOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") // cspell:disable-line
	if err != nil {
		panic(err)
	}

	// Loaded from storage.
	var counter uint64

	// The token is two codes ahead: its button was pressed twice without a
	// sign-in. The look-ahead window absorbs that.
	counter, err = hotp.Verify(context.Background(), "359152", counter)
	fmt.Println(counter, err)

	// A code from before the new counter is no longer accepted.
	_, err = hotp.Verify(context.Background(), "755224", counter)
	fmt.Println(errors.Is(err, mfa.ErrMFAInvalidCode))

	// Output:
	// 3 <nil>
	// true
}

func ExampleHOTP_Resync() {
	hotp, err := mfa.NewHOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") // cspell:disable-line
	if err != nil {
		panic(err)
	}

	var counter uint64

	// The token has run seven codes ahead, past the look-ahead window.
	_, err = hotp.Verify(context.Background(), "162583", counter)
	fmt.Println(errors.Is(err, mfa.ErrMFAInvalidCode))

	// Two codes in a row from the token bring the counter back in step.
	counter, err = hotp.Resync(context.Background(), "162583", "399871", counter)
	fmt.Println(counter, err)

	// Output:
	// true
	// 9 <nil>
}

func ExampleParseKeyURI() {
	key, err := mfa.ParseKeyURI("otpauth://totp/Acme:alice@example.com?secret=" + exampleSecret + "&issuer=Acme&digits=8")
	if err != nil {
		panic(err)
	}

	fmt.Println(key.Type(), key.Issuer(), key.AccountName())
	fmt.Println(key.Algorithm(), key.Digits(), key.Period())

	// Formatting a key never prints its secret.
	fmt.Println(key)

	// Output:
	// totp Acme alice@example.com
	// SHA1 8 30s
	// totp key for Acme:alice@example.com (secret redacted)
}

func ExampleKey_URL() {
	// URL spells out every parameter and escapes names correctly, whatever
	// form the key was read from.
	key, err := mfa.ParseKeyURI(
		"otpauth://hotp/alice@example.com?issuer=AT%26T&secret=jbswy3dpehpk3pxpjbswy3dpehpk3pxp",
	) // cspell:disable-line
	if err != nil {
		panic(err)
	}

	fmt.Println(key.URL())

	// Output:
	// otpauth://hotp/AT&T:alice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=AT%26T&algorithm=SHA1&digits=6&counter=0
}

func ExampleKey_Image() {
	key, err := mfa.GenerateTOTPKey("Acme", "alice@example.com")
	if err != nil {
		panic(err)
	}

	qr, err := key.Image(256, 256)
	if err != nil {
		panic(err)
	}

	// Encode the image for the enrollment page. Do not cache or log it: it
	// contains the secret.
	var page bytes.Buffer

	err = png.Encode(&page, qr)
	if err != nil {
		panic(err)
	}

	fmt.Println(qr.Bounds().Size(), page.Len() > 0)

	// Output:
	// (256,256) true
}

func ExampleBackupCodeManager() {
	ctx := context.Background()

	manager, err := mfa.NewBackupCodeManager()
	if err != nil {
		panic(err)
	}

	// Show set.Codes to the user once, and store set.Hashes.
	set, err := manager.Generate()
	if err != nil {
		panic(err)
	}

	stored := set.Hashes

	fmt.Println("codes issued:", len(set.Codes))

	// Later the user signs in with one of the codes.
	index, err := manager.Verify(ctx, set.Codes[3], stored)
	fmt.Println("matched hash:", index, err)

	// Delete the matched hash, and the code is spent. Against a database,
	// delete that one row and check that a row was really deleted.
	stored = slices.Delete(stored, index, index+1)

	_, err = manager.Verify(ctx, set.Codes[3], stored)
	fmt.Println("second use refused:", errors.Is(err, mfa.ErrMFAInvalidCode))

	// Output:
	// codes issued: 10
	// matched hash: 3 <nil>
	// second use refused: true
}

// accountKey is the context key under which these examples keep the account
// that is being verified.
type accountKey struct{}

// accountOf returns the account stored in ctx, or "" if there is none.
func accountOf(ctx context.Context) string {
	account, ok := ctx.Value(accountKey{}).(string)
	if !ok {
		return ""
	}

	return account
}

// lockout is a RateLimiter that refuses attempts on an account after too many
// failures in a row. It finds the account in the context, so a single lockout
// can guard a verifier that every account shares. A real one keeps its counts
// in shared storage and lets a lock expire.
type lockout struct {
	mu       sync.Mutex
	limit    int
	attempts map[string]int
}

func (l *lockout) Allow(ctx context.Context) (bool, error) {
	account := accountOf(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.attempts[account] >= l.limit {
		return false, nil
	}

	// Count the attempt now, not when its outcome is known. Requests that
	// arrive together would otherwise all pass before any of them is counted.
	l.attempts[account]++

	return true, nil
}

func (l *lockout) Record(ctx context.Context, success bool) {
	account := accountOf(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()

	if success {
		l.attempts[account] = 0
	}
}

func ExampleRateLimiter() {
	// One limiter for the whole application. It reads the account from the
	// context, so the limit applies to each account separately.
	limiter := &lockout{limit: 3, attempts: map[string]int{}}

	alice := context.WithValue(context.Background(), accountKey{}, "alice")
	bob := context.WithValue(context.Background(), accountKey{}, "bob")

	// Real accounts each have a secret of their own.
	totp, err := mfa.NewTOTP(exampleSecret, mfa.WithTOTPClock(exampleClock), mfa.WithTOTPRateLimiter(limiter))
	if err != nil {
		panic(err)
	}

	for range 3 {
		_, err = totp.Verify(alice, "000000", 0)
		fmt.Println("alice, wrong code:", errors.Is(err, mfa.ErrMFAInvalidCode))
	}

	// Three failures in a row: now even the right code is refused for alice.
	_, err = totp.Verify(alice, "365854", 0)
	fmt.Println("alice, locked out:", errors.Is(err, mfa.ErrMFARateLimited))

	// Bob is not affected by the guesses at alice's account.
	_, err = totp.Verify(bob, "365854", 0)
	fmt.Println("bob, accepted:", err == nil)

	// Output:
	// alice, wrong code: true
	// alice, wrong code: true
	// alice, wrong code: true
	// alice, locked out: true
	// bob, accepted: true
}

func ExampleRateLimiterFunc() {
	// Any function can meter attempts. This one allows two; a token bucket
	// such as golang.org/x/time/rate.Limiter plugs in the same way. Whatever
	// keeps the count must belong to the account and outlive the request.
	remaining := 2

	limiter := mfa.RateLimiterFunc(func(context.Context) (bool, error) {
		remaining--

		return remaining >= 0, nil
	})

	hotp, err := mfa.NewHOTP(exampleSecret, mfa.WithHOTPRateLimiter(limiter))
	if err != nil {
		panic(err)
	}

	for range 3 {
		_, err = hotp.Verify(context.Background(), "000000", 0)
		fmt.Println(errors.Is(err, mfa.ErrMFARateLimited))
	}

	// Output:
	// false
	// false
	// true
}
