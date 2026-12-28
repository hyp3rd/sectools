package mfa

import "testing"

func BenchmarkTOTPGenerate(b *testing.B) {
	totp, err := NewTOTP(testSecret, WithTOTPClock(fixedClock(fixtureUnix)))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		_, err = totp.Generate()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTOTPVerify(b *testing.B) {
	totp, err := NewTOTP(testSecret, WithTOTPClock(fixedClock(fixtureUnix)))
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		_, err = totp.Verify(b.Context(), fixtureCode, 0)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkHOTPVerifyMismatch measures the worst case of Verify: a wrong code
// is compared against every counter in the default look-ahead window.
func BenchmarkHOTPVerifyMismatch(b *testing.B) {
	hotp, err := NewHOTP(testSecret)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		_, err = hotp.Verify(b.Context(), "000000", 0)
		if err == nil {
			b.Fatal("a wrong code was accepted")
		}
	}
}

// BenchmarkHOTPResyncMismatch measures the worst case of Resync: every
// counter in the default resync window is tried.
func BenchmarkHOTPResyncMismatch(b *testing.B) {
	hotp, err := NewHOTP(testSecret)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		_, err = hotp.Resync(b.Context(), "000000", "000000", 0)
		if err == nil {
			b.Fatal("wrong codes were accepted")
		}
	}
}
