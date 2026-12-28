package mfa

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"

	"github.com/hyp3rd/sectools/pkg/password"
)

const (
	backupDefaultCount     = 10
	backupMinCount         = 1
	backupMaxCount         = 20
	backupDefaultLength    = 12
	backupMinLength        = 8
	backupMaxLength        = 32
	backupDefaultGroupSize = 4
	backupMinAlphabetSize  = 16
	backupGroupSeparator   = '-'
	// backupDefaultAlphabet has 32 symbols, five bits each. It leaves out I, O,
	// 0 and 1, which are easily mistaken for one another.
	backupDefaultAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // cspell:disable-line

	// backupMaxInputLen bounds the text of a user-supplied code, separators included.
	backupMaxInputLen = 128
	// backupAttemptsPerCode bounds the search for codes that are distinct
	// within one set. A working random source needs one attempt per code.
	backupAttemptsPerCode = 10
	// backupDrawRounds bounds how many batches of random bytes one code may
	// use. A working random source needs one batch, occasionally two.
	backupDrawRounds = 16

	// byteValues is the number of values a random byte can take.
	byteValues = 256
	// noMatch is the index reported when no stored hash matches a code.
	noMatch = -1
)

// BackupHasher hashes backup codes for storage and checks codes against the
// stored hashes.
//
// Implement it to use a scheme other than the built-in Argon2id and bcrypt.
// Both methods receive the bare code: upper case, without separators. Hash
// must salt its output, so that equal codes do not produce equal hashes.
// Implementations must be safe for concurrent use.
type BackupHasher interface {
	// Hash returns an encoded hash of code that Verify can check later.
	Hash(code []byte) (string, error)
	// Verify reports whether code matches hash. A mismatch is (false, nil); an
	// error means that hash could not be read.
	Verify(code []byte, hash string) (bool, error)
}

// passwordHasher adapts a hasher from the password package. Those also report
// whether a hash should be upgraded, which means nothing for a code that is
// spent the moment it matches.
type passwordHasher struct {
	hasher password.Hasher
}

func (h passwordHasher) Hash(code []byte) (string, error) {
	return h.hasher.Hash(code)
}

func (h passwordHasher) Verify(code []byte, hash string) (bool, error) {
	matched, _, err := h.hasher.Verify(code, hash)

	return matched, err
}

// BackupCodeSet is a freshly generated set of backup codes.
//
// Codes[i] is the code whose hash is Hashes[i]. Show Codes to the user once
// and keep no copy; store Hashes.
type BackupCodeSet struct {
	// Codes are the codes in display form, grouped with hyphens.
	Codes []string
	// Hashes are the hashes to store, in the same order as Codes.
	Hashes []string
}

// BackupCodeManager generates and verifies backup codes: single-use codes
// that let a user sign in after losing their authenticator.
//
// The manager stores nothing. [BackupCodeManager.Generate] returns hashes for
// the caller to store, and [BackupCodeManager.Verify] reports which stored
// hash a code matches so that the caller can delete it.
//
// By default a set has 10 codes of 12 characters (60 bits each), displayed as
// XXXX-XXXX-XXXX and hashed with Argon2id.
//
// A BackupCodeManager is immutable and safe for concurrent use.
type BackupCodeManager struct {
	count     int
	length    int
	groupSize int
	alphabet  []byte
	allowed   [byteValues]bool
	hasher    BackupHasher
	reader    io.Reader
	guard     guard
}

// NewBackupCodeManager returns a manager with the defaults described on
// [BackupCodeManager], adjusted by opts. A nil option is ignored. Errors match
// [ErrInvalidMFAConfig] or [ErrMFAConflictingOptions].
func NewBackupCodeManager(opts ...BackupOption) (*BackupCodeManager, error) {
	cfg := backupConfig{
		count:     backupDefaultCount,
		length:    backupDefaultLength,
		groupSize: backupDefaultGroupSize,
		alphabet:  []byte(backupDefaultAlphabet),
		reader:    rand.Reader,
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

	// The group size and the length can be set in either order, so they are
	// checked against each other only now.
	if cfg.groupSize > cfg.length {
		return nil, fmt.Errorf("%w: group size %d is larger than the code length %d", ErrInvalidMFAConfig, cfg.groupSize, cfg.length)
	}

	if cfg.hasher == nil {
		hasher, err := password.NewArgon2id(password.Argon2idInteractive())
		if err != nil {
			return nil, fmt.Errorf("%w: default hasher: %w", ErrInvalidMFAConfig, err)
		}

		cfg.hasher = passwordHasher{hasher: hasher}
	}

	manager := &BackupCodeManager{
		count:     cfg.count,
		length:    cfg.length,
		groupSize: cfg.groupSize,
		alphabet:  cfg.alphabet,
		hasher:    cfg.hasher,
		reader:    cfg.reader,
		guard:     guard{limiter: cfg.limiter},
	}

	for _, symbol := range cfg.alphabet {
		manager.allowed[symbol] = true
	}

	return manager, nil
}

// Generate returns a new set of codes together with their hashes.
//
// Generating a set does not invalidate an earlier one: replace the stored
// hashes with the new ones to do that.
//
// Errors match [ErrMFABackupGenerationFailed] if the random source fails or
// keeps producing unusable output, and [ErrMFABackupHashFailed] if the hasher
// fails. Hashing is deliberately slow, so generating a set takes noticeably
// longer than generating a key.
func (m *BackupCodeManager) Generate() (BackupCodeSet, error) {
	set := BackupCodeSet{
		Codes:  make([]string, 0, m.count),
		Hashes: make([]string, 0, m.count),
	}

	seen := make(map[string]struct{}, m.count)

	for range m.count * backupAttemptsPerCode {
		code, err := m.draw()
		if err != nil {
			return BackupCodeSet{}, err
		}

		_, duplicate := seen[string(code)]
		if duplicate {
			continue
		}

		seen[string(code)] = struct{}{}

		hash, err := m.hasher.Hash(code)
		if err != nil {
			return BackupCodeSet{}, fmt.Errorf("%w: %w", ErrMFABackupHashFailed, err)
		}

		set.Codes = append(set.Codes, m.format(code))
		set.Hashes = append(set.Hashes, hash)

		if len(set.Codes) == m.count {
			return set, nil
		}
	}

	return BackupCodeSet{}, fmt.Errorf("%w: the random source keeps repeating itself", ErrMFABackupGenerationFailed)
}

// Verify checks code against the stored hashes and returns the index of the
// hash it matches.
//
// A backup code is single-use, and the manager stores nothing, so the caller
// must delete hashes[index] before granting access. Delete that one row and
// check that exactly one row was affected, or use a compare-and-swap; writing
// back "the hashes that are left" lets two concurrent requests both spend the
// same code.
//
// The code may be typed in lower case and with or without its separators. On
// failure the index is -1 and the error matches:
//
//   - [ErrMFAInvalidCode] if the code is malformed or matches no hash;
//   - [ErrMFABackupVerificationFailed] if no hash matched and at least one
//     could not be read, so the code cannot be called wrong with certainty, or
//     if ctx ended before the search did;
//   - [ErrMFARateLimited] if a [RateLimiter] refused the attempt.
//
// A hash that cannot be read does not stop a code from matching another one.
//
// Verify runs the hasher against each stored hash until one matches, and a
// wrong code is tried against all of them. With the default hasher every try
// takes milliseconds of CPU time on up to four cores and 64 MiB of memory, so
// always attach a rate limiter with [WithBackupRateLimiter]. Each hash is
// checked with the parameters recorded in it, and all hashes must come from
// the same kind of hasher as the manager is configured with.
func (m *BackupCodeManager) Verify(ctx context.Context, code string, hashes []string) (int, error) {
	err := m.guard.admit(ctx)
	if err != nil {
		return noMatch, err
	}

	index, err := m.verify(ctx, code, hashes)
	m.guard.settle(ctx, err)

	return index, err
}

func (m *BackupCodeManager) verify(ctx context.Context, code string, hashes []string) (int, error) {
	bare, ok := m.normalize(code)
	if !ok {
		return noMatch, ErrMFAInvalidCode
	}

	var unreadable error

	for index, hash := range hashes {
		err := ctx.Err()
		if err != nil {
			return noMatch, fmt.Errorf("%w: %w", ErrMFABackupVerificationFailed, err)
		}

		matched, err := m.hasher.Verify(bare, hash)
		if err != nil {
			// Keep going: one damaged hash must not lock the user out of the
			// codes that are intact. It is only reported if nothing matches.
			unreadable = err

			continue
		}

		if matched {
			return index, nil
		}
	}

	if unreadable != nil {
		return noMatch, fmt.Errorf("%w: a stored hash could not be read: %w", ErrMFABackupVerificationFailed, unreadable)
	}

	return noMatch, ErrMFAInvalidCode
}

// draw returns one code in which every symbol is equally likely.
func (m *BackupCodeManager) draw() ([]byte, error) {
	// A byte has 256 values. Unless the alphabet size divides 256, reducing a
	// byte modulo the size would make the first symbols more likely than the
	// rest, so bytes at or above the largest multiple of the size are skipped.
	usable := byteValues - byteValues%len(m.alphabet)

	code := make([]byte, 0, m.length)
	batch := make([]byte, m.length)

	for range backupDrawRounds {
		_, err := io.ReadFull(m.reader, batch)
		if err != nil {
			return nil, fmt.Errorf("%w: reading random bytes: %w", ErrMFABackupGenerationFailed, err)
		}

		for _, value := range batch {
			if int(value) >= usable {
				continue
			}

			code = append(code, m.alphabet[int(value)%len(m.alphabet)])
			if len(code) == m.length {
				return code, nil
			}
		}
	}

	return nil, fmt.Errorf("%w: the random source keeps producing unusable bytes", ErrMFABackupGenerationFailed)
}

// format returns a code in display form, with a separator between groups.
func (m *BackupCodeManager) format(code []byte) string {
	if m.groupSize == 0 || m.groupSize >= len(code) {
		return string(code)
	}

	var display strings.Builder

	display.Grow(len(code) + len(code)/m.groupSize)

	for index, symbol := range code {
		if index > 0 && index%m.groupSize == 0 {
			display.WriteByte(backupGroupSeparator)
		}

		display.WriteByte(symbol)
	}

	return display.String()
}

// normalize turns what a user typed into the bare code: separators removed
// and letters in upper case. It reports false unless the result has the
// configured length and uses only symbols of the alphabet.
func (m *BackupCodeManager) normalize(input string) ([]byte, bool) {
	if len(input) > backupMaxInputLen {
		return nil, false
	}

	code := make([]byte, 0, m.length)

	for index := range len(input) {
		symbol := input[index]

		switch {
		case isSeparator(symbol):
			continue
		case symbol >= 'a' && symbol <= 'z':
			symbol -= 'a' - 'A'
		default:
			// Checked against the alphabet below.
		}

		if !m.allowed[symbol] {
			return nil, false
		}

		code = append(code, symbol)
	}

	return code, len(code) == m.length
}

// BackupOption configures [NewBackupCodeManager].
type BackupOption func(*backupConfig) error

type backupConfig struct {
	count     int
	length    int
	groupSize int
	alphabet  []byte
	hasher    BackupHasher
	reader    io.Reader
	limiter   RateLimiter
}

// setHasher installs a hasher, refusing to replace one that an earlier option
// already chose: which of the two was meant cannot be guessed.
func (c *backupConfig) setHasher(hasher BackupHasher) error {
	if c.hasher != nil {
		return fmt.Errorf("%w: a backup hasher is already configured", ErrMFAConflictingOptions)
	}

	c.hasher = hasher

	return nil
}

// WithBackupCodeCount sets how many codes a set has, from 1 to 20. The default
// is 10.
//
// [BackupCodeManager.Verify] checks a code against every stored hash, so its
// cost grows with the size of the set.
func WithBackupCodeCount(count int) BackupOption {
	return func(cfg *backupConfig) error {
		if count < backupMinCount || count > backupMaxCount {
			return fmt.Errorf(
				"%w: code count must be between %d and %d, got %d",
				ErrInvalidMFAConfig,
				backupMinCount,
				backupMaxCount,
				count,
			)
		}

		cfg.count = count

		return nil
	}
}

// WithBackupCodeLength sets how many characters a code has, separators not
// counted, from 8 to 32. The default is 12.
//
// With the default alphabet every character adds five bits, so the default
// gives 60 bits per code. Shorter codes are easier to type and easier to
// guess from a stolen hash. Changing the length invalidates every stored
// code, because a code of the old length is no longer accepted as input.
func WithBackupCodeLength(length int) BackupOption {
	return func(cfg *backupConfig) error {
		if length < backupMinLength || length > backupMaxLength {
			return fmt.Errorf(
				"%w: code length must be between %d and %d, got %d",
				ErrInvalidMFAConfig,
				backupMinLength,
				backupMaxLength,
				length,
			)
		}

		cfg.length = length

		return nil
	}
}

// WithBackupCodeGroupSize sets how many characters stand between the hyphens
// of a displayed code. The default is 4; 0 displays codes without hyphens.
// The size must not exceed the code length.
//
// Grouping only affects display. Verification ignores hyphens and spaces.
func WithBackupCodeGroupSize(size int) BackupOption {
	return func(cfg *backupConfig) error {
		if size < 0 {
			return fmt.Errorf("%w: group size must not be negative, got %d", ErrInvalidMFAConfig, size)
		}

		cfg.groupSize = size

		return nil
	}
}

// WithBackupCodeAlphabet sets the symbols codes are made of: at least 16
// distinct characters from A-Z and 0-9. Lower-case letters are upper-cased.
//
// The default has 32 symbols and avoids I, O, 0 and 1. Changing the alphabet
// invalidates stored codes that use symbols the new one lacks.
func WithBackupCodeAlphabet(alphabet string) BackupOption {
	return func(cfg *backupConfig) error {
		symbols, err := parseAlphabet(alphabet)
		if err != nil {
			return err
		}

		cfg.alphabet = symbols

		return nil
	}
}

// WithBackupHasher sets a custom hasher. It cannot be combined with another
// hasher option.
func WithBackupHasher(hasher BackupHasher) BackupOption {
	return func(cfg *backupConfig) error {
		if hasher == nil {
			return fmt.Errorf("%w: backup hasher must not be nil", ErrInvalidMFAConfig)
		}

		return cfg.setHasher(hasher)
	}
}

// WithBackupHasherArgon2id hashes new codes with Argon2id and the given
// parameters. It cannot be combined with another hasher option.
//
// The default is [password.Argon2idInteractive]. Backup codes are random and
// far stronger than passwords, and a wrong code is hashed once per stored
// hash, so the heavier password presets add cost without adding much safety.
// Codes hashed under other Argon2id parameters stay valid: the parameters are
// read from each stored hash.
func WithBackupHasherArgon2id(params password.Argon2idParams) BackupOption {
	return func(cfg *backupConfig) error {
		hasher, err := password.NewArgon2id(params)
		if err != nil {
			return fmt.Errorf("%w: argon2id: %w", ErrInvalidMFAConfig, err)
		}

		return cfg.setHasher(passwordHasher{hasher: hasher})
	}
}

// WithBackupHasherBcrypt hashes new codes with bcrypt at the given cost. It
// cannot be combined with another hasher option.
//
// Stored Argon2id hashes cannot be read by a manager configured for bcrypt,
// nor the other way around.
func WithBackupHasherBcrypt(cost int) BackupOption {
	return func(cfg *backupConfig) error {
		hasher, err := password.NewBcrypt(cost)
		if err != nil {
			return fmt.Errorf("%w: bcrypt: %w", ErrInvalidMFAConfig, err)
		}

		return cfg.setHasher(passwordHasher{hasher: hasher})
	}
}

// WithBackupCodeReader replaces the source of randomness, which is
// [crypto/rand.Reader] by default. It is meant for tests: codes are only as
// unpredictable as the reader. The reader must be safe for concurrent use if
// the manager is.
func WithBackupCodeReader(reader io.Reader) BackupOption {
	return func(cfg *backupConfig) error {
		if reader == nil {
			return fmt.Errorf("%w: reader must not be nil", ErrInvalidMFAConfig)
		}

		cfg.reader = reader

		return nil
	}
}

// WithBackupRateLimiter makes [BackupCodeManager.Verify] consult limiter
// before every attempt and report the outcome to it afterwards. See
// [RateLimiter].
//
// A manager is normally shared by all accounts, so the limiter must tell
// accounts apart, for example by reading the account from the context given
// to Verify. A limiter that keeps a single count would limit every account
// together.
func WithBackupRateLimiter(limiter RateLimiter) BackupOption {
	return func(cfg *backupConfig) error {
		if limiter == nil {
			return fmt.Errorf("%w: rate limiter must not be nil", ErrInvalidMFAConfig)
		}

		cfg.limiter = limiter

		return nil
	}
}

// parseAlphabet upper-cases an alphabet and checks that it is large enough,
// free of repeats, and made of characters that survive being read aloud,
// typed and upper-cased.
func parseAlphabet(alphabet string) ([]byte, error) {
	symbols := []byte(strings.TrimSpace(alphabet))
	if len(symbols) < backupMinAlphabetSize {
		return nil, fmt.Errorf("%w: alphabet needs at least %d symbols, got %d", ErrInvalidMFAConfig, backupMinAlphabetSize, len(symbols))
	}

	var seen [byteValues]bool

	for index, symbol := range symbols {
		if symbol >= 'a' && symbol <= 'z' {
			symbol -= 'a' - 'A'
			symbols[index] = symbol
		}

		isDigit := symbol >= '0' && symbol <= '9'
		isLetter := symbol >= 'A' && symbol <= 'Z'

		if !isDigit && !isLetter {
			return nil, fmt.Errorf("%w: alphabet may only contain A-Z and 0-9", ErrInvalidMFAConfig)
		}

		if seen[symbol] {
			return nil, fmt.Errorf("%w: alphabet repeats %q", ErrInvalidMFAConfig, symbol)
		}

		seen[symbol] = true
	}

	return symbols, nil
}
