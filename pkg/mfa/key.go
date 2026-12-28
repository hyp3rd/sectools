package mfa

import (
	"crypto/rand"
	"fmt"
	"image"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"github.com/hyp3rd/ewrap"
)

const (
	keyURIScheme = "otpauth"

	keyParamSecret    = "secret"
	keyParamIssuer    = "issuer"
	keyParamAlgorithm = "algorithm"
	keyParamDigits    = "digits"
	keyParamPeriod    = "period"
	keyParamCounter   = "counter"

	// labelSeparator divides issuer and account name in the label of a key URI.
	labelSeparator = ":"
)

// KeyType tells time-based keys from counter-based ones.
type KeyType string

const (
	// KeyTypeTOTP marks a key for time-based codes, verified with [TOTP].
	KeyTypeTOTP KeyType = "totp"
	// KeyTypeHOTP marks a key for counter-based codes, verified with [HOTP].
	KeyTypeHOTP KeyType = "hotp"
)

// Key is everything an authenticator app needs to produce codes for one
// account: the shared secret, the code parameters, and the names the app
// displays.
//
// Create one with [GenerateTOTPKey] or [GenerateHOTPKey] when a user enrolls,
// or read an existing one with [ParseKeyURI]. Hand it to the user's app as a
// QR code ([Key.Image]) or as a URI ([Key.URL]); offer [Key.Secret] for manual
// entry. Confirm the enrollment by verifying a first code with [Key.TOTP] or
// [Key.HOTP], then store the secret, encrypted, together with any parameter
// that is not a default.
//
// The secret is as sensitive as a password. The fmt package never prints it,
// whichever verb is used and however deeply the Key is nested in the value
// being printed, but [Key.Secret], [Key.URL] and [Key.Image] reveal it: keep
// their results out of logs, traces and error messages.
//
// A Key is immutable and safe for concurrent use. Its zero value is not a
// usable key.
type Key struct {
	kind      KeyType
	issuer    string
	account   string
	secret    keyMaterial
	algorithm Algorithm
	digits    Digits
	period    time.Duration
	counter   uint64
}

// GenerateTOTPKey creates a key for time-based codes with a new random secret.
//
// issuer names the service and accountName the user, typically an email
// address or login; authenticator apps show both. They are trimmed, must not
// be empty, and must not contain a colon or control characters.
//
// Without options the key has a 20-byte secret and asks for six-digit
// HMAC-SHA1 codes every 30 seconds, which every authenticator app supports. A
// nil option is ignored. Errors match [ErrMFAMissingIssuer],
// [ErrMFAMissingAccountName] or [ErrInvalidMFAConfig].
func GenerateTOTPKey(issuer, accountName string, opts ...TOTPKeyOption) (*Key, error) {
	cfg := totpKeyConfig{
		keyConfig: defaultKeyConfig(),
		period:    totpDefaultPeriod,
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

	key, err := newKey(KeyTypeTOTP, issuer, accountName, cfg.keyConfig)
	if err != nil {
		return nil, err
	}

	key.period = cfg.period

	return key, nil
}

// GenerateHOTPKey creates a key for counter-based codes with a new random
// secret. The counter starts at zero.
//
// issuer and accountName are treated as by [GenerateTOTPKey]. Without options
// the key has a 20-byte secret and asks for six-digit HMAC-SHA1 codes. A nil
// option is ignored. Errors match [ErrMFAMissingIssuer],
// [ErrMFAMissingAccountName] or [ErrInvalidMFAConfig].
func GenerateHOTPKey(issuer, accountName string, opts ...HOTPKeyOption) (*Key, error) {
	cfg := hotpKeyConfig{keyConfig: defaultKeyConfig()}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		err := opt(&cfg)
		if err != nil {
			return nil, err
		}
	}

	return newKey(KeyTypeHOTP, issuer, accountName, cfg.keyConfig)
}

// ParseKeyURI reads a key from an otpauth:// URI in the Key Uri Format that
// authenticator apps exchange, for example
//
//	otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme
//
// It accepts what [Key.URL] writes as well as URIs from other sources: any
// parameter order, missing optional parameters, and a missing HOTP counter,
// which is read as zero. If the label and the issuer parameter name different
// issuers, the parameter wins. Unknown parameters are ignored.
//
// It rejects whatever this package could not verify codes for: an unsupported
// type, algorithm or number of digits, a period outside 15 seconds to 5
// minutes, a secret shorter than 10 or longer than 64 bytes, and a missing
// account name. It also rejects what a careful generator never writes: a
// parameter of the format given twice, a number with a sign or leading zeros,
// user information and a fragment.
//
// Every error matches [ErrMFAInvalidKeyURI], and also the more specific error
// where there is one, such as [ErrMFASecretTooShort]. No error contains any
// part of the URI, because the URI carries the secret.
func ParseKeyURI(uri string) (*Key, error) {
	parsed, err := url.Parse(strings.TrimSpace(uri))
	if err != nil {
		// The parser's message quotes its input, so it is deliberately dropped.
		return nil, fmt.Errorf("%w: it is not a well-formed URI", ErrMFAInvalidKeyURI)
	}

	if parsed.Scheme != keyURIScheme || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf(
			"%w: it must have the form %s://TYPE/LABEL?PARAMETERS, without user information or a fragment",
			ErrMFAInvalidKeyURI, keyURIScheme,
		)
	}

	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: its parameters are not well-formed", ErrMFAInvalidKeyURI)
	}

	key := &Key{kind: KeyType(strings.ToLower(parsed.Host))}

	err = key.read(parsed.Path, keyParams(query))
	if err != nil {
		return nil, err
	}

	return key, nil
}

// Type reports whether the key is time-based or counter-based.
func (k Key) Type() KeyType {
	return k.kind
}

// Issuer returns the name of the service the key belongs to. It is empty for
// keys parsed from a URI that names no issuer.
func (k Key) Issuer() string {
	return k.issuer
}

// AccountName returns the name of the user account the key belongs to.
func (k Key) AccountName() string {
	return k.account
}

// Secret returns the shared secret as upper-case base32 without padding: the form
// users type into an authenticator app and the form [NewTOTP] and [NewHOTP]
// accept. It is sensitive; see [Key].
func (k Key) Secret() string {
	return secretEncoding().EncodeToString(k.secret.raw())
}

// Algorithm returns the HMAC hash function of the key.
func (k Key) Algorithm() Algorithm {
	return k.algorithm
}

// Digits returns the length of the codes the key produces.
func (k Key) Digits() Digits {
	return k.digits
}

// Period returns how long each code of a time-based key is valid. It is zero
// for counter-based keys.
func (k Key) Period() time.Duration {
	return k.period
}

// Counter returns the initial counter of a counter-based key. It is zero for
// time-based keys.
func (k Key) Counter() uint64 {
	return k.counter
}

// URL returns the key as an otpauth:// URI, with every parameter spelled out
// and the secret included. It is sensitive; see [Key].
//
// [ParseKeyURI] reads the result back into an identical key.
func (k Key) URL() string {
	var uri strings.Builder

	uri.WriteString(keyURIScheme)
	uri.WriteString("://")
	uri.WriteString(string(k.kind))
	uri.WriteString("/")

	// The label is a path segment: it is percent-encoded, and a space becomes
	// %20. The colon between issuer and account name stays literal.
	if k.issuer != "" {
		uri.WriteString(url.PathEscape(k.issuer))
		uri.WriteString(labelSeparator)
	}

	uri.WriteString(url.PathEscape(k.account))

	writeKeyParam(&uri, "?", keyParamSecret, k.Secret())

	if k.issuer != "" {
		writeKeyParam(&uri, "&", keyParamIssuer, k.issuer)
	}

	writeKeyParam(&uri, "&", keyParamAlgorithm, k.algorithm.String())
	writeKeyParam(&uri, "&", keyParamDigits, strconv.Itoa(int(k.digits)))

	if k.kind == KeyTypeTOTP {
		writeKeyParam(&uri, "&", keyParamPeriod, strconv.FormatInt(int64(k.period/time.Second), decimalBase))
	} else {
		writeKeyParam(&uri, "&", keyParamCounter, strconv.FormatUint(k.counter, decimalBase))
	}

	return uri.String()
}

// Image returns a QR code of [Key.URL], width by height pixels, for an
// authenticator app to scan. It is sensitive; see [Key].
//
// The code fills the image almost to the edge, so display it on a light
// background with some margin around it; scanners need that quiet zone.
//
// It fails with [ErrInvalidMFAConfig] if the size is smaller than the code's
// own grid (a few dozen modules each way) or if the names in the key are too
// long for a QR code.
func (k Key) Image(width, height int) (image.Image, error) {
	code, err := qr.Encode(k.URL(), qr.M, qr.Auto)
	if err != nil {
		// The encoder's message quotes the URI, so it is deliberately dropped.
		return nil, fmt.Errorf("%w: the key is too large for a QR code", ErrInvalidMFAConfig)
	}

	scaled, err := barcode.Scale(code, width, height)
	if err != nil {
		return nil, fmt.Errorf("%w: image size: %w", ErrInvalidMFAConfig, err)
	}

	return scaled, nil
}

// TOTP returns a verifier for the key, configured with the key's digits,
// algorithm and period. Options are applied afterwards.
//
// It fails with [ErrInvalidMFAConfig] for a counter-based key. A secret
// shorter than 16 bytes is refused as by [NewTOTP] unless
// [WithTOTPSecretMinBytes] allows it.
func (k Key) TOTP(opts ...TOTPOption) (*TOTP, error) {
	if k.kind != KeyTypeTOTP {
		return nil, fmt.Errorf("%w: a %s key cannot be verified as %s", ErrInvalidMFAConfig, k.kind, KeyTypeTOTP)
	}

	fromKey := []TOTPOption{
		WithTOTPDigits(k.digits),
		WithTOTPAlgorithm(k.algorithm),
		WithTOTPPeriod(k.period),
	}

	return NewTOTP(k.Secret(), slices.Concat(fromKey, opts)...)
}

// HOTP returns a verifier for the key, configured with the key's digits and
// algorithm. Options are applied afterwards. Start verifying at
// [Key.Counter].
//
// It fails with [ErrInvalidMFAConfig] for a time-based key. A secret shorter
// than 16 bytes is refused as by [NewHOTP] unless [WithHOTPSecretMinBytes]
// allows it.
func (k Key) HOTP(opts ...HOTPOption) (*HOTP, error) {
	if k.kind != KeyTypeHOTP {
		return nil, fmt.Errorf("%w: a %s key cannot be verified as %s", ErrInvalidMFAConfig, k.kind, KeyTypeHOTP)
	}

	fromKey := []HOTPOption{
		WithHOTPDigits(k.digits),
		WithHOTPAlgorithm(k.algorithm),
	}

	return NewHOTP(k.Secret(), slices.Concat(fromKey, opts)...)
}

// String describes the key without its secret, for example
// "totp key for Acme:alice@example.com (secret redacted)". Use [Key.URL] for
// the URI.
func (k Key) String() string {
	label := k.account
	if k.issuer != "" {
		label = k.issuer + labelSeparator + k.account
	}

	return string(k.kind) + " key for " + label + " (secret redacted)"
}

// Format implements [fmt.Formatter]: every verb, including %#v and %d, prints
// [Key.String]. On the few paths where fmt does not call Format, the secret
// still stays out of the output, because of how the Key holds it.
func (k Key) Format(state fmt.State, _ rune) {
	fmt.Fprintf(state, "%s", k.String())
}

// newKey validates the identity and draws a random secret.
func newKey(kind KeyType, issuer, accountName string, cfg keyConfig) (*Key, error) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return nil, ErrMFAMissingIssuer
	}

	accountName = strings.TrimSpace(accountName)
	if accountName == "" {
		return nil, ErrMFAMissingAccountName
	}

	problem := nameProblem(issuer)
	if problem != "" {
		return nil, fmt.Errorf("%w: issuer %s", ErrInvalidMFAConfig, problem)
	}

	problem = nameProblem(accountName)
	if problem != "" {
		return nil, fmt.Errorf("%w: account name %s", ErrInvalidMFAConfig, problem)
	}

	secret := make([]byte, cfg.secretSize)

	_, err := rand.Read(secret)
	if err != nil {
		return nil, ewrap.Wrap(err, "mfa: cannot read random bytes for the secret")
	}

	return &Key{
		kind:      kind,
		issuer:    issuer,
		account:   accountName,
		secret:    seal(secret),
		algorithm: cfg.algorithm,
		digits:    cfg.digits,
	}, nil
}

// nameProblem says what stops an issuer or account name from being carried in
// the label of a key URI and shown by an authenticator app. It returns the
// empty string for a usable name, which includes no name at all.
//
// It returns a description, not an error, because the same problem is a
// configuration error when a key is generated and a malformed URI when one is
// parsed.
func nameProblem(name string) string {
	switch {
	case !utf8.ValidString(name):
		return "is not valid UTF-8"
	case strings.Contains(name, labelSeparator):
		return "must not contain a colon, which separates issuer and account name"
	case strings.ContainsFunc(name, unicode.IsControl):
		return "must not contain control characters"
	default:
		return ""
	}
}

// writeKeyParam appends one query parameter. Values are escaped so that only
// unreserved characters stay literal and a space becomes %20 instead of the
// plus sign that form encoding would use: authenticator apps decode the query
// as a URI, not as a form, and would display the plus.
func writeKeyParam(uri *strings.Builder, separator, name, value string) {
	uri.WriteString(separator)
	uri.WriteString(name)
	uri.WriteString("=")
	uri.WriteString(strings.ReplaceAll(url.QueryEscape(value), "+", "%20"))
}

// keyParams is the query of a key URI.
type keyParams url.Values

// checkRepeats rejects a URI that gives one of the format's parameters more
// than once, whether or not the parameter applies to the key's type: two
// parsers could disagree about which value counts.
func (p keyParams) checkRepeats() error {
	known := []string{
		keyParamSecret, keyParamIssuer, keyParamAlgorithm,
		keyParamDigits, keyParamPeriod, keyParamCounter,
	}

	for _, name := range known {
		if len(p[name]) > 1 {
			return fmt.Errorf("%w: parameter %s is repeated", ErrMFAInvalidKeyURI, name)
		}
	}

	return nil
}

// value returns the value of a parameter and whether it is present.
func (p keyParams) value(name string) (string, bool) {
	values := p[name]
	if len(values) == 0 {
		return "", false
	}

	return values[0], true
}

// read fills in the key from the path and the parameters of a key URI. Every
// error it returns matches [ErrMFAInvalidKeyURI].
func (k *Key) read(path string, params keyParams) error {
	err := params.checkRepeats()
	if err != nil {
		return err
	}

	err = k.readLabel(path, params)
	if err != nil {
		return err
	}

	err = k.readSecret(params)
	if err != nil {
		return err
	}

	err = k.readCodeParams(params)
	if err != nil {
		return err
	}

	return k.readMovingFactor(params)
}

// readLabel sets the issuer and account name from the path of the URI and the
// issuer parameter.
func (k *Key) readLabel(path string, params keyParams) error {
	if k.kind != KeyTypeTOTP && k.kind != KeyTypeHOTP {
		return fmt.Errorf("%w: the type must be %s or %s", ErrMFAInvalidKeyURI, KeyTypeTOTP, KeyTypeHOTP)
	}

	label := strings.TrimPrefix(path, "/")

	issuer, account, found := strings.Cut(label, labelSeparator)
	if !found {
		issuer, account = "", label
	}

	explicit, _ := params.value(keyParamIssuer)
	if strings.TrimSpace(explicit) != "" {
		issuer = explicit
	}

	k.issuer = strings.TrimSpace(issuer)
	k.account = strings.TrimSpace(account)

	if k.account == "" {
		return fmt.Errorf("%w: %w", ErrMFAInvalidKeyURI, ErrMFAMissingAccountName)
	}

	problem := nameProblem(k.issuer)
	if problem != "" {
		return fmt.Errorf("%w: the issuer %s", ErrMFAInvalidKeyURI, problem)
	}

	problem = nameProblem(k.account)
	if problem != "" {
		return fmt.Errorf("%w: the account name %s", ErrMFAInvalidKeyURI, problem)
	}

	return nil
}

// readSecret sets the secret from its parameter.
func (k *Key) readSecret(params keyParams) error {
	text, _ := params.value(keyParamSecret)

	secret, err := decodeSecret(text, minSecretBytesFloor)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMFAInvalidKeyURI, err)
	}

	k.secret = seal(secret)

	return nil
}

// readCodeParams sets the algorithm and the number of digits, which default
// to SHA1 and six when the URI does not name them.
func (k *Key) readCodeParams(params keyParams) error {
	code := defaultCodeParams()

	algorithm, present := params.value(keyParamAlgorithm)
	if present {
		parsed, err := parseAlgorithm(algorithm)
		if err != nil {
			return err
		}

		code.algorithm = parsed
	}

	digits, present := params.value(keyParamDigits)
	if present {
		parsed, err := parseDigits(digits)
		if err != nil {
			return err
		}

		code.digits = parsed
	}

	k.algorithm, k.digits = code.algorithm, code.digits

	return nil
}

// readMovingFactor sets the period of a time-based key or the counter of a
// counter-based one. A parameter that belongs to the other type is ignored.
func (k *Key) readMovingFactor(params keyParams) error {
	if k.kind == KeyTypeHOTP {
		return k.readCounter(params)
	}

	k.period = totpDefaultPeriod

	text, present := params.value(keyParamPeriod)
	if !present {
		return nil
	}

	// The text must be exactly how the number is written: no sign, no leading
	// zeros. Two parsers can then never read one URI as two different keys.
	seconds, err := strconv.ParseInt(text, decimalBase, strconv.IntSize)
	if err != nil || strconv.FormatInt(seconds, decimalBase) != text {
		return fmt.Errorf("%w: the period must be a plain number of seconds", ErrMFAInvalidKeyURI)
	}

	if seconds < int64(totpMinPeriod/time.Second) || seconds > int64(totpMaxPeriod/time.Second) {
		return fmt.Errorf("%w: the period must be between %s and %s", ErrMFAInvalidKeyURI, totpMinPeriod, totpMaxPeriod)
	}

	k.period = time.Duration(seconds) * time.Second

	return nil
}

// readCounter sets the initial counter of a counter-based key. The format
// requires the parameter, but many generators leave it out, so a missing
// counter is read as zero.
func (k *Key) readCounter(params keyParams) error {
	text, present := params.value(keyParamCounter)
	if !present {
		return nil
	}

	counter, err := strconv.ParseUint(text, decimalBase, counterBytes*bitsPerByte)
	if err != nil || strconv.FormatUint(counter, decimalBase) != text {
		return fmt.Errorf("%w: the counter must be a plain number between 0 and 2^64-1", ErrMFAInvalidKeyURI)
	}

	k.counter = counter

	return nil
}

func parseAlgorithm(name string) (Algorithm, error) {
	for _, algorithm := range []Algorithm{AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512} {
		if strings.EqualFold(name, algorithm.String()) {
			return algorithm, nil
		}
	}

	return 0, fmt.Errorf("%w: the algorithm must be SHA1, SHA256 or SHA512", ErrMFAInvalidKeyURI)
}

func parseDigits(text string) (Digits, error) {
	for _, digits := range []Digits{DigitsSix, DigitsEight} {
		if text == strconv.Itoa(int(digits)) {
			return digits, nil
		}
	}

	return 0, fmt.Errorf("%w: digits must be %d or %d", ErrMFAInvalidKeyURI, DigitsSix, DigitsEight)
}

// TOTPKeyOption configures [GenerateTOTPKey].
type TOTPKeyOption func(*totpKeyConfig) error

// HOTPKeyOption configures [GenerateHOTPKey].
type HOTPKeyOption func(*hotpKeyConfig) error

// keyConfig holds the settings shared by both kinds of key.
type keyConfig struct {
	codeParams

	secretSize int
}

type totpKeyConfig struct {
	keyConfig

	period time.Duration
}

type hotpKeyConfig struct {
	keyConfig
}

func defaultKeyConfig() keyConfig {
	return keyConfig{
		codeParams: defaultCodeParams(),
		secretSize: defaultSecretBytes,
	}
}

func (c *keyConfig) setSecretSize(size int) error {
	err := validateSecretSize(size)
	if err != nil {
		return err
	}

	c.secretSize = size

	return nil
}

// WithTOTPKeyDigits asks the authenticator for [DigitsSix] (the default) or
// [DigitsEight] codes.
func WithTOTPKeyDigits(digits Digits) TOTPKeyOption {
	return func(cfg *totpKeyConfig) error {
		return cfg.setDigits(digits)
	}
}

// WithTOTPKeyAlgorithm asks the authenticator for another HMAC hash function.
// The default is [AlgorithmSHA1]; see [Algorithm] before changing it.
func WithTOTPKeyAlgorithm(algorithm Algorithm) TOTPKeyOption {
	return func(cfg *totpKeyConfig) error {
		return cfg.setAlgorithm(algorithm)
	}
}

// WithTOTPKeyPeriod sets how long each code is valid: a whole number of
// seconds from 15 seconds to 5 minutes. The default is 30 seconds, and some
// authenticator apps support nothing else.
func WithTOTPKeyPeriod(period time.Duration) TOTPKeyOption {
	return func(cfg *totpKeyConfig) error {
		err := validatePeriod(period)
		if err != nil {
			return err
		}

		cfg.period = period

		return nil
	}
}

// WithTOTPKeySecretSize sets the size of the generated secret, from 10 to 64
// bytes. The default is 20, as RFC 4226 recommends. A secret under 16 bytes
// is below what the RFC requires and what [NewTOTP] accepts by default.
func WithTOTPKeySecretSize(size int) TOTPKeyOption {
	return func(cfg *totpKeyConfig) error {
		return cfg.setSecretSize(size)
	}
}

// WithHOTPKeyDigits asks the token for [DigitsSix] (the default) or
// [DigitsEight] codes.
func WithHOTPKeyDigits(digits Digits) HOTPKeyOption {
	return func(cfg *hotpKeyConfig) error {
		return cfg.setDigits(digits)
	}
}

// WithHOTPKeyAlgorithm asks the token for another HMAC hash function. The
// default is [AlgorithmSHA1]; see [Algorithm] before changing it.
func WithHOTPKeyAlgorithm(algorithm Algorithm) HOTPKeyOption {
	return func(cfg *hotpKeyConfig) error {
		return cfg.setAlgorithm(algorithm)
	}
}

// WithHOTPKeySecretSize sets the size of the generated secret, from 10 to 64
// bytes. The default is 20, as RFC 4226 recommends. A secret under 16 bytes
// is below what the RFC requires and what [NewHOTP] accepts by default.
func WithHOTPKeySecretSize(size int) HOTPKeyOption {
	return func(cfg *hotpKeyConfig) error {
		return cfg.setSecretSize(size)
	}
}
