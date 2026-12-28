package mfa

// #nosec G505 -- RFC 4226 mandates HMAC-SHA1, which does not rely on the collision resistance that SHA-1 has lost.
import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"strconv"
)

const (
	// defaultSecretBytes is the size of generated secrets: the 160 bits that
	// RFC 4226 section 4 recommends.
	defaultSecretBytes = 20
	// defaultMinSecretBytes is the smallest secret accepted without an opt-in:
	// the 128 bits that RFC 4226 section 4 requires.
	defaultMinSecretBytes = 16
	// minSecretBytesFloor is the smallest minimum that can be configured. It
	// admits the 80-bit secrets issued by older deployments.
	minSecretBytesFloor = 10
	// maxSecretBytes is the largest secret accepted: the HMAC-SHA512 output
	// size, which is also the longest key in the RFC 6238 test vectors.
	maxSecretBytes = 64

	// maxSecretInputLen bounds the base32 text of a secret, separators included.
	maxSecretInputLen = 256
	// maxCodeInputLen bounds the text of a user-supplied code, separators included.
	maxCodeInputLen = 64

	// maxDigits is the longest code the package produces.
	maxDigits = int(DigitsEight)

	counterBytes      = 8
	decimalBase       = 10
	decimalDigits     = "0123456789"
	base32Padding     = "="
	base32BitsPerChar = 5
	bitsPerByte       = 8
	truncationBytes   = 4
	// truncationOffsetMask selects the low four bits of the last digest byte.
	truncationOffsetMask = 0x0f
	// truncationValueMask clears the sign bit of the truncated digest.
	truncationValueMask = 0x7fffffff
)

// Algorithm identifies the hash function inside the HMAC that produces
// one-time passwords.
//
// The authenticator and the verifier must use the same algorithm. Prefer
// [AlgorithmSHA1] unless every authenticator app in use is known to support
// something else: several popular apps ignore the algorithm in a provisioning
// URI and always compute SHA-1 codes. HMAC-SHA1 is not affected by the
// collision attacks on SHA-1.
type Algorithm int

const (
	// AlgorithmSHA1 selects HMAC-SHA1, the default and the most widely supported.
	AlgorithmSHA1 Algorithm = iota
	// AlgorithmSHA256 selects HMAC-SHA256.
	AlgorithmSHA256
	// AlgorithmSHA512 selects HMAC-SHA512.
	AlgorithmSHA512
)

// String returns the name used for the algorithm in otpauth:// URIs, such as
// "SHA1". It never panics; unknown values render as "Algorithm(n)".
func (a Algorithm) String() string {
	switch a {
	case AlgorithmSHA1:
		return "SHA1"
	case AlgorithmSHA256:
		return "SHA256"
	case AlgorithmSHA512:
		return "SHA512"
	default:
		return "Algorithm(" + strconv.Itoa(int(a)) + ")"
	}
}

// hasher returns the hash constructor for the algorithm, or nil if the
// algorithm is not supported.
func (a Algorithm) hasher() func() hash.Hash {
	switch a {
	case AlgorithmSHA1:
		return sha1.New
	case AlgorithmSHA256:
		return sha256.New
	case AlgorithmSHA512:
		return sha512.New
	default:
		return nil
	}
}

// Digits is the number of decimal digits in a one-time password.
//
// The authenticator and the verifier must use the same value. Six is what
// users expect and what every authenticator app supports.
type Digits int

const (
	// DigitsSix produces six-digit codes. It is the default.
	DigitsSix Digits = 6
	// DigitsEight produces eight-digit codes.
	DigitsEight Digits = 8
)

// modulus returns 10 raised to the number of digits.
func (d Digits) modulus() uint32 {
	modulus := uint32(1)

	for range int(d) {
		modulus *= decimalBase
	}

	return modulus
}

// codeParams are the settings that decide which code a secret produces. The
// authenticator and the verifier must agree on every one of them.
type codeParams struct {
	digits    Digits
	algorithm Algorithm
}

func defaultCodeParams() codeParams {
	return codeParams{digits: DigitsSix, algorithm: AlgorithmSHA1}
}

func (p *codeParams) setDigits(digits Digits) error {
	if digits != DigitsSix && digits != DigitsEight {
		return fmt.Errorf("%w: digits must be %d or %d, got %d", ErrInvalidMFAConfig, DigitsSix, DigitsEight, digits)
	}

	p.digits = digits

	return nil
}

func (p *codeParams) setAlgorithm(algorithm Algorithm) error {
	if algorithm.hasher() == nil {
		return fmt.Errorf("%w: unsupported algorithm %s", ErrInvalidMFAConfig, algorithm)
	}

	p.algorithm = algorithm

	return nil
}

// verifierConfig holds the settings shared by the TOTP and HOTP verifiers.
type verifierConfig struct {
	codeParams

	minSecretBytes int
	limiter        RateLimiter
}

func defaultVerifierConfig() verifierConfig {
	return verifierConfig{
		codeParams:     defaultCodeParams(),
		minSecretBytes: defaultMinSecretBytes,
	}
}

func (c *verifierConfig) setMinSecretBytes(minBytes int) error {
	err := validateSecretSize(minBytes)
	if err != nil {
		return err
	}

	c.minSecretBytes = minBytes

	return nil
}

func (c *verifierConfig) setRateLimiter(limiter RateLimiter) error {
	if limiter == nil {
		return fmt.Errorf("%w: rate limiter must not be nil", ErrInvalidMFAConfig)
	}

	c.limiter = limiter

	return nil
}

// validateSecretSize checks a secret size in bytes against the range the
// package supports.
func validateSecretSize(size int) error {
	if size < minSecretBytesFloor || size > maxSecretBytes {
		return fmt.Errorf(
			"%w: secret size must be between %d and %d bytes, got %d",
			ErrInvalidMFAConfig, minSecretBytesFloor, maxSecretBytes, size,
		)
	}

	return nil
}

// codeDigits holds a one-time password as ASCII digits. Only the leading
// digits of the configured length are meaningful.
type codeDigits [maxDigits]byte

// keyMaterial yields the bytes of a secret. A [Key] and the verifiers hold
// their secret as one of these, never as a slice.
//
// It is a function for one reason: the fmt package cannot see inside a
// function value. It prints one as an address on every path, including those
// where it bypasses Format and String methods and dumps a value by reflection
// (an unsuitable verb, or an unexported field of a caller's struct). A slice
// would be printed there, and so would a pointer to one.
type keyMaterial func() []byte

// seal returns key in a form that formatting cannot reach.
func seal(key []byte) keyMaterial {
	return func() []byte {
		return key
	}
}

// raw returns the key bytes. It is nil for the zero value of a type that has
// not been given a secret.
func (m keyMaterial) raw() []byte {
	if m == nil {
		return nil
	}

	return m()
}

// engine computes the HOTP function of RFC 4226 for one secret and one code
// format. TOTP is the same function applied to a time step instead of an event
// counter, so both verifiers are built on it.
//
// An engine is immutable and safe for concurrent use.
type engine struct {
	secret  keyMaterial
	newHash func() hash.Hash
	digits  int
	modulus uint32
}

// newEngine validates and decodes secret and prepares an engine for it.
func newEngine(secret string, params codeParams, minSecretBytes int) (engine, error) {
	key, err := decodeSecret(secret, minSecretBytes)
	if err != nil {
		return engine{}, err
	}

	return engine{
		secret:  seal(key),
		newHash: params.algorithm.hasher(),
		digits:  int(params.digits),
		modulus: params.digits.modulus(),
	}, nil
}

// mac returns a keyed HMAC. One instance serves every candidate examined by a
// single verification; it must not be shared between goroutines.
func (e *engine) mac() hash.Hash {
	return hmac.New(e.newHash, e.secret.raw())
}

// code returns the one-time password for counter.
func (e *engine) code(mac hash.Hash, counter uint64) codeDigits {
	var message [counterBytes]byte

	binary.BigEndian.PutUint64(message[:], counter)

	mac.Reset()
	mac.Write(message[:])

	var buffer [sha512.Size]byte

	digest := mac.Sum(buffer[:0])

	// Dynamic truncation, RFC 4226 section 5.3: the low four bits of the last
	// byte select four bytes of the digest, whose top bit is dropped so that
	// the result is the same on platforms with and without signed arithmetic.
	offset := digest[len(digest)-1] & truncationOffsetMask
	value := binary.BigEndian.Uint32(digest[offset:offset+truncationBytes]) & truncationValueMask
	value %= e.modulus

	var code codeDigits

	for i := e.digits - 1; i >= 0; i-- {
		code[i] = decimalDigits[value%decimalBase]
		value /= decimalBase
	}

	return code
}

// format returns the one-time password for counter as text.
func (e *engine) format(counter uint64) string {
	code := e.code(e.mac(), counter)

	return string(code[:e.digits])
}

// parse extracts the digits of a user-supplied code. White space and hyphens,
// which apps and users add for readability ("123 456"), are skipped. It
// reports false unless exactly the configured number of ASCII digits remains.
func (e *engine) parse(input string) (codeDigits, bool) {
	var code codeDigits

	if len(input) > maxCodeInputLen {
		return code, false
	}

	count := 0

	for i := range len(input) {
		char := input[i]

		switch {
		case isSeparator(char):
			continue
		case char < '0' || char > '9' || count == e.digits:
			return codeDigits{}, false
		default:
			code[count] = char
			count++
		}
	}

	return code, count == e.digits
}

// matches reports whether the one-time password for counter equals want.
func (e *engine) matches(mac hash.Hash, counter uint64, want codeDigits) bool {
	got := e.code(mac, counter)

	return subtle.ConstantTimeCompare(got[:e.digits], want[:e.digits]) == 1
}

// decodeSecret turns the base32 text of a secret into key bytes.
//
// It accepts what people and apps actually produce: lower case, trailing
// padding, and the spaces or hyphens that long secrets are grouped with. The
// returned error never contains any part of the secret.
func decodeSecret(secret string, minBytes int) ([]byte, error) {
	if len(secret) > maxSecretInputLen {
		return nil, fmt.Errorf("%w: more than %d characters", ErrMFASecretTooLong, maxSecretInputLen)
	}

	text := make([]byte, 0, len(secret))

	for i := range len(secret) {
		char := secret[i]

		switch {
		case isSeparator(char):
			continue
		case char >= 'a' && char <= 'z':
			char -= 'a' - 'A'
		default:
			// Everything else is left for the base32 decoder to accept or reject.
		}

		text = append(text, char)
	}

	text = bytes.TrimRight(text, base32Padding)
	if len(text) == 0 {
		return nil, fmt.Errorf("%w: it is empty", ErrMFAInvalidSecret)
	}

	if !isBase32Len(len(text)) {
		return nil, fmt.Errorf("%w: its length is not possible for base32", ErrMFAInvalidSecret)
	}

	encoding := secretEncoding()
	key := make([]byte, encoding.DecodedLen(len(text)))

	size, err := encoding.Decode(key, text)
	if err != nil {
		return nil, fmt.Errorf("%w: it is not base32", ErrMFAInvalidSecret)
	}

	switch {
	case size < minBytes:
		return nil, fmt.Errorf("%w: got %d bytes, need at least %d", ErrMFASecretTooShort, size, minBytes)
	case size > maxSecretBytes:
		return nil, fmt.Errorf("%w: got %d bytes, at most %d are accepted", ErrMFASecretTooLong, size, maxSecretBytes)
	default:
		return key[:size], nil
	}
}

// secretEncoding is the base32 alphabet of RFC 4648 without padding, the form
// in which authenticator apps exchange secrets.
func secretEncoding() *base32.Encoding {
	return base32.StdEncoding.WithPadding(base32.NoPadding)
}

// isBase32Len reports whether a base32 string without padding can have the given
// length.
//
// Every character carries five bits. If five or more bits are left over after
// the last whole byte, the final character encodes no data at all, which no
// encoder produces: the text was truncated or has stray characters. The
// standard decoder drops such a tail silently, and with it part of the key, so
// the length is checked here first.
func isBase32Len(length int) bool {
	return length*base32BitsPerChar%bitsPerByte < base32BitsPerChar
}

// isSeparator reports whether char is whitespace or a hyphen, the characters
// that codes and secrets are grouped with for reading and typing.
func isSeparator(char byte) bool {
	switch char {
	case ' ', '-', '\t', '\n', '\r':
		return true
	default:
		return false
	}
}
