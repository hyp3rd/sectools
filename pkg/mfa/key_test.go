package mfa

import (
	"fmt"
	"image"
	"strings"
	"testing"
	"time"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	totpURIPrefix = "otpauth://totp/Acme:alice@example.com?secret="
	hotpURIPrefix = "otpauth://hotp/alice?secret="

	totpCanonicalURI = totpURIPrefix + testSecret + "&issuer=Acme&algorithm=SHA1&digits=6&period=30"

	hotpCanonicalURI = "otpauth://hotp/Acme:alice@example.com?secret=" + testSecret +
		"&issuer=Acme&algorithm=SHA256&digits=8&counter=7"

	// hotpV130URI has the form GenerateHOTPKey produced in sectools v1.3.0, which
	// omitted the counter and ordered the parameters alphabetically.
	hotpV130URI = "otpauth://hotp/Acme:a@b.c?algorithm=SHA1&digits=6&issuer=Acme&secret=" + testSecret

	defaultPeriod = 30 * time.Second
	qrSize        = 256
)

func mustParseKey(t *testing.T, uri string) *Key {
	t.Helper()

	key, err := ParseKeyURI(uri)
	require.NoError(t, err)

	return key
}

// secretSize decodes a key's secret with the standard library, independently
// of the package's own decoder, and returns its length in bytes.
func secretSize(t *testing.T, key *Key) int {
	t.Helper()

	raw, err := secretEncoding().DecodeString(key.Secret())
	require.NoError(t, err, "the secret must be base32 without padding")

	return len(raw)
}

// keyFields is everything a Key reports about itself.
type keyFields struct {
	kind      KeyType
	issuer    string
	account   string
	secret    string
	algorithm Algorithm
	digits    Digits
	period    time.Duration
	counter   uint64
}

func fieldsOf(key *Key) keyFields {
	return keyFields{
		kind: key.Type(), issuer: key.Issuer(), account: key.AccountName(), secret: key.Secret(),
		algorithm: key.Algorithm(), digits: key.Digits(), period: key.Period(), counter: key.Counter(),
	}
}

func TestGenerateTOTPKeyDefaults(t *testing.T) {
	t.Parallel()

	key, err := GenerateTOTPKey(testIssuer, testAccount)
	require.NoError(t, err)

	want := keyFields{
		kind: KeyTypeTOTP, issuer: testIssuer, account: testAccount, secret: key.Secret(),
		algorithm: AlgorithmSHA1, digits: DigitsSix, period: defaultPeriod,
	}
	require.Equal(t, want, fieldsOf(key))
	require.Equal(t, 20, secretSize(t, key))

	other, err := GenerateTOTPKey(testIssuer, testAccount)
	require.NoError(t, err)
	require.NotEqual(t, key.Secret(), other.Secret(), "every key needs its own secret")
}

func TestGenerateHOTPKeyDefaults(t *testing.T) {
	t.Parallel()

	key, err := GenerateHOTPKey(testIssuer, testAccount)
	require.NoError(t, err)

	want := keyFields{
		kind: KeyTypeHOTP, issuer: testIssuer, account: testAccount, secret: key.Secret(),
		algorithm: AlgorithmSHA1, digits: DigitsSix,
	}
	require.Equal(t, want, fieldsOf(key))
	require.Equal(t, 20, secretSize(t, key))
}

func TestGenerateKeyAppliesOptions(t *testing.T) {
	t.Parallel()

	totpKey, err := GenerateTOTPKey(
		testIssuer, testAccount,
		nil,
		WithTOTPKeyDigits(DigitsEight),
		WithTOTPKeyAlgorithm(AlgorithmSHA512),
		WithTOTPKeyPeriod(time.Minute),
		WithTOTPKeySecretSize(64),
	)
	require.NoError(t, err)
	require.Equal(t, DigitsEight, totpKey.Digits())
	require.Equal(t, AlgorithmSHA512, totpKey.Algorithm())
	require.Equal(t, time.Minute, totpKey.Period())
	require.Equal(t, 64, secretSize(t, totpKey))

	hotpKey, err := GenerateHOTPKey(
		testIssuer, testAccount,
		nil,
		WithHOTPKeyDigits(DigitsEight),
		WithHOTPKeyAlgorithm(AlgorithmSHA256),
		WithHOTPKeySecretSize(10),
	)
	require.NoError(t, err)
	require.Equal(t, DigitsEight, hotpKey.Digits())
	require.Equal(t, AlgorithmSHA256, hotpKey.Algorithm())
	require.Equal(t, 10, secretSize(t, hotpKey))
}

func TestGenerateKeyRejectsInvalidIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		issuer  string
		account string
		wantErr error
	}{
		{"no issuer", "", testAccount, ErrMFAMissingIssuer},
		{"blank issuer", " \t", testAccount, ErrMFAMissingIssuer},
		{"no account", testIssuer, "", ErrMFAMissingAccountName},
		{"blank account", testIssuer, "  ", ErrMFAMissingAccountName},
		{"colon in the issuer", "Acme: Prod", testAccount, ErrInvalidMFAConfig},
		{"colon in the account", testIssuer, "team:alice", ErrInvalidMFAConfig},
		{"line break in the issuer", "Acme\nCorp", testAccount, ErrInvalidMFAConfig},
		{"control character in the account", testIssuer, "alice\x00", ErrInvalidMFAConfig},
		{"invalid UTF-8 in the issuer", "Acme\xff", testAccount, ErrInvalidMFAConfig},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := GenerateTOTPKey(tt.issuer, tt.account)
			require.ErrorIs(t, err, tt.wantErr)

			_, err = GenerateHOTPKey(tt.issuer, tt.account)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestGenerateKeyTrimsIdentity(t *testing.T) {
	t.Parallel()

	key, err := GenerateTOTPKey("  Acme ", "\talice@example.com\n")
	require.NoError(t, err)
	require.Equal(t, testIssuer, key.Issuer())
	require.Equal(t, testAccount, key.AccountName())
}

func TestGenerateKeyRejectsInvalidOptions(t *testing.T) {
	t.Parallel()

	totpOptions := map[string]TOTPKeyOption{
		aboutDigits:    WithTOTPKeyDigits(Digits(7)),
		aboutAlgorithm: WithTOTPKeyAlgorithm(Algorithm(3)),
		aboutPeriod:    WithTOTPKeyPeriod(10 * time.Second),
		aboutSecret:    WithTOTPKeySecretSize(9),
	}

	for mention, opt := range totpOptions {
		_, err := GenerateTOTPKey(testIssuer, testAccount, opt)
		requireConfigError(t, err, ErrInvalidMFAConfig, mention)
	}

	hotpOptions := map[string]HOTPKeyOption{
		aboutDigits:    WithHOTPKeyDigits(Digits(10)),
		aboutAlgorithm: WithHOTPKeyAlgorithm(Algorithm(-1)),
		aboutSecret:    WithHOTPKeySecretSize(65),
	}

	for mention, opt := range hotpOptions {
		_, err := GenerateHOTPKey(testIssuer, testAccount, opt)
		requireConfigError(t, err, ErrInvalidMFAConfig, mention)
	}
}

// identityCase gives, for an issuer and account name, the label and the issuer
// parameter as they must appear in a key URI. A label is a path segment and
// keeps characters such as & and + literally; a query value must escape them;
// and both write a space as %20.
type identityCase struct {
	name      string
	issuer    string
	account   string
	wantLabel string
	wantQuery string
}

func identityCases() []identityCase {
	return []identityCase{
		{"plain", testIssuer, testAccount, "Acme:alice@example.com", testIssuer},
		{"space", "Acme Corp", testAccount, "Acme%20Corp:alice@example.com", "Acme%20Corp"},
		{"ampersand", "AT&T", testAccount, "AT&T:alice@example.com", "AT%26T"},
		{"plus addressing", testIssuer, "alice+test@example.com", "Acme:alice+test@example.com", testIssuer},
		{"equals and plus", "A=B+C", "alice", "A=B+C:alice", "A%3DB%2BC"},
		{"slash", "R&D / Ops", "alice", "R&D%20%2F%20Ops:alice", "R%26D%20%2F%20Ops"},
		{"percent", "100%", "alice", "100%25:alice", "100%25"},
		{"question mark and hash", "what?#", "alice", "what%3F%23:alice", "what%3F%23"},
		{"non-ASCII", "Zürich AG", "jürgen", "Z%C3%BCrich%20AG:j%C3%BCrgen", "Z%C3%BCrich%20AG"}, // cspell:disable-line
	}
}

func TestGeneratedKeyURL(t *testing.T) {
	t.Parallel()

	for _, tt := range identityCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			totpKey, err := GenerateTOTPKey(tt.issuer, tt.account)
			require.NoError(t, err)

			wantTOTP := "otpauth://totp/" + tt.wantLabel + "?secret=" + totpKey.Secret() +
				"&issuer=" + tt.wantQuery + "&algorithm=SHA1&digits=6&period=30"
			require.Equal(t, wantTOTP, totpKey.URL())

			hotpKey, err := GenerateHOTPKey(tt.issuer, tt.account)
			require.NoError(t, err)

			wantHOTP := "otpauth://hotp/" + tt.wantLabel + "?secret=" + hotpKey.Secret() +
				"&issuer=" + tt.wantQuery + "&algorithm=SHA1&digits=6&counter=0"
			require.Equal(t, wantHOTP, hotpKey.URL())

			// The identity must survive the trip through the URI unchanged.
			for _, key := range []*Key{totpKey, hotpKey} {
				require.Equal(t, fieldsOf(key), fieldsOf(mustParseKey(t, key.URL())))
				require.Equal(t, tt.issuer, key.Issuer())
				require.Equal(t, tt.account, key.AccountName())
			}
		})
	}
}

func TestGeneratedKeyURLCarriesNonDefaultParameters(t *testing.T) {
	t.Parallel()

	key, err := GenerateTOTPKey(
		testIssuer, testAccount,
		WithTOTPKeyDigits(DigitsEight), WithTOTPKeyAlgorithm(AlgorithmSHA256), WithTOTPKeyPeriod(time.Minute),
	)
	require.NoError(t, err)
	require.Equal(t, totpURIPrefix+key.Secret()+"&issuer=Acme&algorithm=SHA256&digits=8&period=60", key.URL())
}

type parseCase struct {
	name string
	uri  string
	want keyFields
}

// baseTOTP is the key that totpCanonicalURI describes.
func baseTOTP(change func(*keyFields)) keyFields {
	fields := keyFields{
		kind: KeyTypeTOTP, issuer: testIssuer, account: testAccount, secret: testSecret,
		algorithm: AlgorithmSHA1, digits: DigitsSix, period: defaultPeriod,
	}

	if change != nil {
		change(&fields)
	}

	return fields
}

// labelCases covers how issuer and account name are read from a URI.
func labelCases() []parseCase {
	const unlabeled = "otpauth://totp/alice@example.com?secret=" + testSecret

	return []parseCase{
		{"canonical totp", totpCanonicalURI, baseTOTP(nil)},
		{"issuer only as a parameter", unlabeled + "&issuer=Acme", baseTOTP(nil)},
		{"issuer only in the label", totpURIPrefix + testSecret, baseTOTP(nil)},
		{"encoded colon and space in the label", "otpauth://totp/Acme%3A%20alice@example.com?secret=" + testSecret, baseTOTP(nil)},
		{"no issuer", unlabeled, baseTOTP(func(f *keyFields) { f.issuer = "" })},
		{
			"issuer parameter wins over the label", "otpauth://totp/Old:alice@example.com?secret=" + testSecret + "&issuer=New",
			baseTOTP(func(f *keyFields) { f.issuer = "New" }),
		},
		{
			"space written as a plus in the query", unlabeled + "&issuer=Acme+Corp",
			baseTOTP(func(f *keyFields) { f.issuer = "Acme Corp" }),
		},
		{"upper-case scheme and type", "OTPAUTH://TOTP/Acme:alice@example.com?secret=" + testSecret, baseTOTP(nil)},
		{"surrounding whitespace", "  " + totpCanonicalURI + "\n", baseTOTP(nil)},
		{"unknown parameters are ignored", totpCanonicalURI + "&color=blue&image=logo", baseTOTP(nil)},
	}
}

// parameterCases covers how the secret and the code parameters are read.
func parameterCases() []parseCase {
	return []parseCase{
		{
			"canonical hotp", hotpCanonicalURI,
			keyFields{
				kind: KeyTypeHOTP, issuer: testIssuer, account: testAccount, secret: testSecret,
				algorithm: AlgorithmSHA256, digits: DigitsEight, counter: 7,
			},
		},
		{
			"10-byte secret", totpURIPrefix + shortSecret,
			baseTOTP(func(f *keyFields) { f.secret = shortSecret }),
		},
		{
			"lower-case and padded secret", totpURIPrefix + "jbswy3dpehpk3pxp%3D%3D%3D%3D%3D%3D", // cspell:disable-line
			baseTOTP(func(f *keyFields) { f.secret = shortSecret }),
		},
		{
			"explicit parameters", totpURIPrefix + testSecret + "&algorithm=sha512&digits=8&period=60",
			baseTOTP(func(f *keyFields) { f.algorithm, f.digits, f.period = AlgorithmSHA512, DigitsEight, time.Minute }),
		},
		{
			"hotp without a counter, as v1.3.0 wrote it", hotpV130URI,
			keyFields{
				kind: KeyTypeHOTP, issuer: testIssuer, account: "a@b.c", secret: testSecret,
				algorithm: AlgorithmSHA1, digits: DigitsSix,
			},
		},
		{
			"largest counter", hotpURIPrefix + testSecret + "&counter=18446744073709551615",
			keyFields{
				kind: KeyTypeHOTP, account: "alice", secret: testSecret,
				algorithm: AlgorithmSHA1, digits: DigitsSix, counter: 18446744073709551615,
			},
		},
	}
}

func runParseCases(t *testing.T, cases []parseCase) {
	t.Helper()

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, fieldsOf(mustParseKey(t, tt.uri)))
		})
	}
}

func TestParseKeyURIReadsTheLabel(t *testing.T) {
	t.Parallel()

	runParseCases(t, labelCases())
}

func TestParseKeyURIReadsTheParameters(t *testing.T) {
	t.Parallel()

	runParseCases(t, parameterCases())
}

type rejectCase struct {
	name string
	uri  string
	also error
}

// malformedURICases are URIs that are broken as URIs or name no usable key.
func malformedURICases() []rejectCase {
	const unlabeled = "otpauth://totp/Acme:alice@example.com?"

	return []rejectCase{
		{name: "nothing", uri: ""},
		{name: "not a URI", uri: "just some text"},
		{name: "wrong scheme", uri: "https://totp/Acme:alice@example.com?secret=" + testSecret},
		{name: "unknown type", uri: "otpauth://steam/Acme:alice@example.com?secret=" + testSecret},
		{name: "missing type", uri: "otpauth:///Acme:alice@example.com?secret=" + testSecret},
		{name: "missing label", uri: "otpauth://totp/?secret=" + testSecret, also: ErrMFAMissingAccountName},
		{name: "label with only an issuer", uri: "otpauth://totp/Acme:?secret=" + testSecret, also: ErrMFAMissingAccountName},
		{name: "second colon in the label", uri: "otpauth://totp/Acme:team:alice?secret=" + testSecret},
		{name: "missing secret", uri: unlabeled + "issuer=Acme", also: ErrMFAInvalidSecret},
		{name: "empty secret", uri: unlabeled + "secret=", also: ErrMFAInvalidSecret},
		{name: "secret is not base32", uri: unlabeled + "secret=not-base32-0189", also: ErrMFAInvalidSecret},
		{name: "secret too short", uri: unlabeled + "secret=" + shortSecret[:13], also: ErrMFASecretTooShort},
		{name: "broken escape in the label", uri: "otpauth://totp/Acme%zz:alice?secret=" + testSecret},
		{name: "broken escape in the query", uri: totpURIPrefix + testSecret + "&issuer=%zz"},
		{name: "space in the type", uri: "otpauth://to tp/Acme:alice?secret=" + testSecret},
		{name: "control character in the label", uri: "otpauth://totp/Acme:ali%00ce?secret=" + testSecret},
		{name: "user information", uri: "otpauth://user@totp/Acme:alice?secret=" + testSecret},
	}
}

// unsupportedParameterCases are well-formed URIs asking for something the
// package cannot verify.
func unsupportedParameterCases() []rejectCase {
	const (
		totp = totpURIPrefix + testSecret
		hotp = hotpURIPrefix + testSecret
	)

	return []rejectCase{
		{name: "repeated secret", uri: totp + "&secret=" + shortSecret},
		{name: "repeated digits", uri: totp + "&digits=6&digits=8"},
		{name: "repeated issuer", uri: totp + "&issuer=Acme&issuer=Other"},
		{name: "repeated algorithm", uri: totp + "&algorithm=SHA1&algorithm=SHA256"},
		{name: "colon in the issuer parameter", uri: totp + "&issuer=Acme%3AProd"},
		{name: "line break in the issuer parameter", uri: totp + "&issuer=Acme%0AProd"},
		{name: "seven digits requested", uri: totp + "&digits=7"},
		{name: "digits not a number", uri: totp + "&digits=six"},
		{name: "unsupported algorithm", uri: totp + "&algorithm=MD5"},
		{name: "period too short", uri: totp + "&period=10"},
		{name: "period too long", uri: totp + "&period=301"},
		{name: "period zero", uri: totp + "&period=0"},
		{name: "negative period", uri: totp + "&period=-30"},
		{name: "period not a number", uri: totp + "&period=30s"},
		{name: "period overflows", uri: totp + "&period=99999999999999999999"},
		{name: "negative counter", uri: hotp + "&counter=-1"},
		{name: "counter overflows", uri: hotp + "&counter=18446744073709551616"},
		{name: "counter not a number", uri: hotp + "&counter=one"},
		{name: "repeated counter on a totp key", uri: totp + "&counter=5&counter=6"},
		{name: "repeated period on an hotp key", uri: hotp + "&period=30&period=60"},
		{name: "period with a sign", uri: totp + "&period=%2B30"},
		{name: "period with a leading zero", uri: totp + "&period=030"},
		{name: "counter with a leading zero", uri: hotp + "&counter=007"},
		{name: "digits with a leading zero", uri: totp + "&digits=06"},
		{name: "fragment", uri: totp + "#counter=9"},
	}
}

func runRejectCases(t *testing.T, cases []rejectCase) {
	t.Helper()

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key, err := ParseKeyURI(tt.uri)
			require.ErrorIs(t, err, ErrMFAInvalidKeyURI)
			require.Nil(t, key, "no key may be returned together with an error")

			if tt.also != nil {
				require.ErrorIs(t, err, tt.also)
			}

			// Whatever went wrong, the message must not echo the secret.
			require.NotContains(t, err.Error(), testSecret[:8])

			// A URI is input, not configuration, and is reported as such, once.
			require.NotErrorIs(t, err, ErrInvalidMFAConfig)
			require.Equal(t, 1, strings.Count(err.Error(), ErrMFAInvalidKeyURI.Error()), err.Error())
		})
	}
}

func TestParseKeyURIRejectsMalformedURIs(t *testing.T) {
	t.Parallel()

	runRejectCases(t, malformedURICases())
}

func TestParseKeyURIRejectsUnsupportedParameters(t *testing.T) {
	t.Parallel()

	runRejectCases(t, unsupportedParameterCases())
}

func TestParsedKeyURLIsCanonical(t *testing.T) {
	t.Parallel()

	const unlabeled = "otpauth://totp/alice@example.com?secret=" + testSecret

	tests := []struct {
		name string
		uri  string
		want string
	}{
		{"canonical totp is unchanged", totpCanonicalURI, totpCanonicalURI},
		{"canonical hotp is unchanged", hotpCanonicalURI, hotpCanonicalURI},
		{
			"defaults and ordering are made explicit",
			"OTPAUTH://TOTP/Acme%3A%20alice@example.com?issuer=Acme&secret=" + strings.ToLower(testSecret),
			totpCanonicalURI,
		},
		{
			"a v1.3.0 hotp URI gains its counter", hotpV130URI,
			"otpauth://hotp/Acme:a@b.c?secret=" + testSecret + "&issuer=Acme&algorithm=SHA1&digits=6&counter=0",
		},
		{"a key without an issuer has no issuer parameter", unlabeled, unlabeled + "&algorithm=SHA1&digits=6&period=30"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, mustParseKey(t, tt.uri).URL())
		})
	}
}

func TestKeyFormattingNeverShowsTheSecret(t *testing.T) {
	t.Parallel()

	const redacted = "totp key for Acme:alice@example.com (secret redacted)"

	key := mustParseKey(t, totpCanonicalURI)
	require.Equal(t, redacted, key.String())

	// Every verb, on the pointer and on the value, must print the same thing.
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		assert.Equal(t, redacted, fmt.Sprintf(verb, key), "%s of a *Key", verb)
		assert.Equal(t, redacted, fmt.Sprintf(verb, *key), "%s of a Key", verb)
	}

	withoutIssuer := mustParseKey(t, "otpauth://hotp/alice@example.com?secret="+testSecret)
	require.Equal(t, "hotp key for alice@example.com (secret redacted)", withoutIssuer.String())
}

// colorsIn counts the distinct colors of an image.
func colorsIn(img image.Image) int {
	colors := map[[4]uint32]struct{}{}
	bounds := img.Bounds()

	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, a := img.At(x, y).RGBA()
			colors[[4]uint32{r, g, b, a}] = struct{}{}
		}
	}

	return len(colors)
}

func TestKeyImage(t *testing.T) {
	t.Parallel()

	key := mustParseKey(t, totpCanonicalURI)

	img, err := key.Image(qrSize, qrSize)
	require.NoError(t, err)
	require.Equal(t, image.Pt(qrSize, qrSize), img.Bounds().Size())

	// A QR code has dark and light modules; a blank image would not scan.
	require.GreaterOrEqual(t, colorsIn(img), 2)

	// It must be the code of the URI, and not, say, of the redacted description.
	require.True(t, sameImage(img, qrOf(t, key.URL())))
	require.False(t, sameImage(img, qrOf(t, key.String())))

	_, err = key.Image(1, 1)
	require.ErrorIs(t, err, ErrInvalidMFAConfig, "a 1x1 image cannot hold a QR code")
}

// qrOf renders text as a QR code with the barcode library directly.
func qrOf(t *testing.T, text string) image.Image {
	t.Helper()

	code, err := qr.Encode(text, qr.M, qr.Auto)
	require.NoError(t, err)

	scaled, err := barcode.Scale(code, qrSize, qrSize)
	require.NoError(t, err)

	return scaled
}

// sameImage reports whether two images have the same size and pixels.
func sameImage(left, right image.Image) bool {
	bounds := left.Bounds()
	if bounds != right.Bounds() {
		return false
	}

	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			if left.At(x, y) != right.At(x, y) {
				return false
			}
		}
	}

	return true
}

func TestKeyImageErrorDoesNotLeakSecret(t *testing.T) {
	t.Parallel()

	// A URI this long fits in no QR code. The encoder's own error quotes the
	// text it was given, which here includes the secret.
	key, err := GenerateTOTPKey(testIssuer, strings.Repeat("a", 4000))
	require.NoError(t, err)

	_, err = key.Image(qrSize, qrSize)
	require.ErrorIs(t, err, ErrInvalidMFAConfig)
	require.NotContains(t, err.Error(), key.Secret())
}

func TestKeyBuildsTheMatchingTOTP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		uri  string
		want string
	}{
		{"defaults", totpCanonicalURI, fixtureCode},
		// Captured from sectools v1.3.0 for SHA-512, eight digits, one minute.
		{"parameters come from the key", totpURIPrefix + testSecret + "&algorithm=SHA512&digits=8&period=60", "22468020"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			totp, err := mustParseKey(t, tt.uri).TOTP(WithTOTPClock(fixedClock(fixtureUnix)))
			require.NoError(t, err)

			got, err := totp.Generate()
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestKeyBuildsTheMatchingHOTP(t *testing.T) {
	t.Parallel()

	key := mustParseKey(t, hotpURIPrefix+rfcSecret(rfcKeySHA256)+"&algorithm=SHA256&digits=8")

	hotp, err := key.HOTP()
	require.NoError(t, err)

	// RFC 6238 appendix B, time 59, which is counter 1.
	require.Equal(t, "46119246", hotp.Generate(1))
}

func TestKeyRefusesTheWrongKindOfVerifier(t *testing.T) {
	t.Parallel()

	const reason = "cannot be verified as"

	_, err := mustParseKey(t, totpCanonicalURI).HOTP()
	requireConfigError(t, err, ErrInvalidMFAConfig, reason)

	_, err = mustParseKey(t, hotpCanonicalURI).TOTP()
	requireConfigError(t, err, ErrInvalidMFAConfig, reason)
}

func TestKeyWithShortSecretNeedsTheOptIn(t *testing.T) {
	t.Parallel()

	totpKey := mustParseKey(t, totpURIPrefix+shortSecret)

	_, err := totpKey.TOTP()
	require.ErrorIs(t, err, ErrMFASecretTooShort)

	_, err = totpKey.TOTP(WithTOTPSecretMinBytes(10))
	require.NoError(t, err)

	hotpKey := mustParseKey(t, hotpURIPrefix+shortSecret)

	_, err = hotpKey.HOTP()
	require.ErrorIs(t, err, ErrMFASecretTooShort)

	_, err = hotpKey.HOTP(WithHOTPSecretMinBytes(10))
	require.NoError(t, err)
}

func TestEnrollmentRoundTrip(t *testing.T) {
	t.Parallel()

	// What an application does: create a key, show it, confirm the first code.
	key, err := GenerateTOTPKey(testIssuer, testAccount, WithTOTPKeyDigits(DigitsEight), WithTOTPKeyPeriod(time.Minute))
	require.NoError(t, err)

	server, err := key.TOTP()
	require.NoError(t, err)

	// The authenticator only ever sees the URI.
	authenticator, err := mustParseKey(t, key.URL()).TOTP()
	require.NoError(t, err)

	code, err := authenticator.Generate()
	require.NoError(t, err)
	require.Len(t, code, 8)

	_, err = server.Verify(t.Context(), code, 0)
	require.NoError(t, err)
}

func TestZeroKeyIsHarmless(t *testing.T) {
	t.Parallel()

	// A Key that was never given a secret is not usable, but it must not panic
	// when it is inspected or printed.
	var key Key

	require.Empty(t, key.Secret())
	require.NotPanics(t, func() { _ = key.URL() })
	require.NotPanics(t, func() { _ = fmt.Sprintf("%v %+v %#v", key, &key, key) })

	_, err := key.TOTP()
	require.ErrorIs(t, err, ErrInvalidMFAConfig)

	_, err = key.HOTP()
	require.ErrorIs(t, err, ErrInvalidMFAConfig)
}
