package mfa

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// stripSeparators removes the characters that codes are grouped with. It is
// written independently of the package's own parsing, as the oracle for it.
func stripSeparators(text string) string {
	return strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "").Replace(text)
}

// upperASCII upper-cases the letters a to z and nothing else.
func upperASCII(text string) string {
	return strings.Map(func(char rune) rune {
		if char >= 'a' && char <= 'z' {
			return char - ('a' - 'A')
		}

		return char
	}, text)
}

// requireUsableKey checks what must hold for every key ParseKeyURI accepts:
// it is written back as a URI that reads as the same key, writing that key
// again changes nothing, and a verifier can be built from it.
func requireUsableKey(t *testing.T, key *Key) {
	t.Helper()

	canonical := key.URL()

	again, err := ParseKeyURI(canonical)
	require.NoError(t, err, "the URI written for an accepted key is rejected: %s", canonical)
	require.Equal(t, canonical, again.URL(), "the canonical URI is not stable")
	require.Equal(t, fieldsOf(key), fieldsOf(again), "the key changed on the way through its URI")

	switch key.Type() {
	case KeyTypeTOTP:
		_, err = key.TOTP(WithTOTPSecretMinBytes(minSecretBytesFloor))
	case KeyTypeHOTP:
		_, err = key.HOTP(WithHOTPSecretMinBytes(minSecretBytesFloor))
	default:
		require.Fail(t, "accepted a key of an unknown type", key.Type())
	}

	require.NoError(t, err, "no verifier can be built for an accepted key: %s", canonical)
}

func FuzzParseKeyURI(f *testing.F) {
	seeds := []string{
		totpCanonicalURI,
		hotpCanonicalURI,
		hotpV130URI,
		"otpauth://totp/alice@example.com?secret=" + shortSecret,
		"otpauth://totp/Acme%3A%20alice@example.com?secret=" + testSecret + "&issuer=AT%26T&digits=8&period=60",
		"OTPAUTH://HOTP/%2Fx?secret=" + testSecret + "&counter=18446744073709551615&algorithm=sha512",
		"otpauth://totp/a:b:c?secret=" + testSecret,
		"otpauth://totp/%zz?secret=" + testSecret,
		"otpauth://totp/?secret=",
		"otpauth:totp/alice?secret=" + testSecret,
		"https://example.com/",
		"",
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, uri string) {
		key, err := ParseKeyURI(uri)
		if err != nil {
			require.ErrorIs(t, err, ErrMFAInvalidKeyURI)
			require.Nil(t, key, "a key was returned together with an error")

			return
		}

		requireUsableKey(t, key)
	})
}

// requireSecretError checks what decodeSecret promises about a rejected
// secret: a known kind of error whose text does not repeat the input.
func requireSecretError(t *testing.T, secret string, err error) {
	t.Helper()

	known := errors.Is(err, ErrMFAInvalidSecret) || errors.Is(err, ErrMFASecretTooShort) || errors.Is(err, ErrMFASecretTooLong)
	require.True(t, known, "unexpected kind of error: %v", err)

	// A long enough input cannot appear in the message by accident.
	const longEnough = 8
	if len(secret) >= longEnough {
		require.NotContains(t, err.Error(), secret, "the error text contains the secret")
	}
}

func FuzzDecodeSecret(f *testing.F) {
	seeds := []string{
		testSecret,
		shortSecret,
		strings.ToLower(testSecret),
		"JBSW Y3DP-EHPK 3PXP", // cspell:disable-line
		shortSecret + "======",
		testSecret + "A",
		"=",
		"",
		"JBſWY3DPEHPK3PXP", // cspell:disable-line
		strings.Repeat("A", 300),
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, secret string) {
		key, err := decodeSecret(secret, minSecretBytesFloor)
		if err != nil {
			requireSecretError(t, secret, err)

			return
		}

		require.GreaterOrEqual(t, len(key), minSecretBytesFloor)
		require.LessOrEqual(t, len(key), maxSecretBytes)

		// The canonical spelling of an accepted secret is the same key.
		again, err := decodeSecret(secretEncoding().EncodeToString(key), minSecretBytesFloor)
		require.NoError(t, err)
		require.Equal(t, key, again)
	})
}

func FuzzOTPCodeInput(f *testing.F) {
	seeds := []string{
		fixtureCode, codeBefore, codeAfter,
		" 365 854", "365-854\n", "3 6 5 8 5 4", wrongCode, "36585", "3658544",
		"", "abcdef", "３６５８５４", "365854\x00", strings.Repeat("9", 100), strings.Repeat(" ", 60) + fixtureCode,
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	totp, err := NewTOTP(testSecret, WithTOTPClock(fixedClock(fixtureUnix)))
	require.NoError(f, err)

	// With the default skew of one step, exactly these codes are valid.
	valid := map[string]uint64{
		codeBefore:  fixtureStep - 1,
		fixtureCode: fixtureStep,
		codeAfter:   fixtureStep + 1,
	}

	f.Fuzz(func(t *testing.T, code string) {
		wantStep, wantAccepted := valid[stripSeparators(code)]
		wantAccepted = wantAccepted && len(code) <= maxCodeInputLen

		step, err := totp.Verify(t.Context(), code, 0)
		if !wantAccepted {
			require.ErrorIs(t, err, ErrMFAInvalidCode, "accepted %q", code)
			require.Zero(t, step, "a rejected code changed the step")

			return
		}

		require.NoError(t, err, "rejected %q", code)
		require.Equal(t, wantStep, step)
	})
}

func FuzzBackupCodeInput(f *testing.F) {
	const bare = firstCountedBare

	// Two stored codes, so that the index reported for a match means something.
	other := strings.Repeat("Z", len(bare))
	hashes := []string{"plain:" + other, "plain:" + bare}
	valid := map[string]int{other: 0, bare: 1}

	seeds := []string{
		bare, firstCountedCode, strings.ToLower(firstCountedCode), " AbCd-EfGh-JkLm\n", // cspell:disable-line
		mistyped(bare), bare[:11], bare + "A", "", "0" + bare[1:], "ABCD_EFGH_JKLM", // cspell:disable-line
		"À" + bare[1:], strings.Repeat("-", 200) + bare, other, strings.ToLower(other),
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	manager, err := NewBackupCodeManager(WithBackupHasher(&plainHasher{}))
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, code string) {
		wantIndex, wantAccepted := valid[upperASCII(stripSeparators(code))]
		wantAccepted = wantAccepted && len(code) <= backupMaxInputLen

		index, err := manager.Verify(t.Context(), code, hashes)
		if !wantAccepted {
			require.ErrorIs(t, err, ErrMFAInvalidCode, "accepted %q", code)
			require.Equal(t, noMatch, index)

			return
		}

		require.NoError(t, err, "rejected %q", code)
		require.Equal(t, wantIndex, index)
	})
}
