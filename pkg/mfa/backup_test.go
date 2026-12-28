package mfa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/hyp3rd/sectools/pkg/password"
)

const (
	// A code and its hash as sectools v1.3.0 produced them with its default
	// hasher (Argon2id, 128 MiB, 2 passes) and with bcrypt at cost 10. Hashes
	// like these sit in the databases of existing deployments.
	//nolint:gosec
	v130ArgonCode = "URD7-A9PG-CJFB" // cspell:disable-line
	//nolint:gosec
	v130ArgonHash = "$argon2id$v=19$m=131072,t=2,p=4$" +
		"ZvJ1lWqPWWf+fPOjTtMLWw$NwN/qA1lHmHhh8ZQS/ZgR+4UiI1brAfcy93SYSGczZE" // cspell:disable-line
	//nolint:gosec
	v130BcryptCode = "424X-PS7R-FXWU" // cspell:disable-line
	//nolint:gosec
	v130BcryptHash = "$2a$10$CCMXi5zRc64wp88jV8Bs1uso2C0x/amIUcC2TEvp1/oKDixYbMKU." // cspell:disable-line

	// firstCountedCode is the code drawn from a countingReader with the
	// default settings: bytes 0 to 11 select the first twelve symbols.
	firstCountedCode = "ABCD-EFGH-JKLM" // cspell:disable-line
	firstCountedBare = "ABCDEFGHJKLM"   // cspell:disable-line

	// alphabet33 has one symbol more than the default, so that some random
	// bytes must be discarded to keep the codes uniform.
	alphabet33 = "ABCDEFGHJKLMNPQRSTUVWXYZ234567890" // cspell:disable-line

	corruptHash = "corrupted"

	aboutAlphabet = "alphabet"
	aboutHasher   = "hasher"
	aboutGroup    = "group"
)

var errHasherBroken = errors.New("hasher is broken")

// countingReader produces the bytes 0, 1, 2, ... and wraps around after 255.
type countingReader struct {
	next byte
}

func (r *countingReader) Read(buffer []byte) (int, error) {
	for i := range buffer {
		buffer[i] = r.next
		r.next++
	}

	return len(buffer), nil
}

// constantReader produces one byte value forever.
type constantReader byte

func (r constantReader) Read(buffer []byte) (int, error) {
	for i := range buffer {
		buffer[i] = byte(r)
	}

	return len(buffer), nil
}

// plainHasher stores codes in the clear, which makes visible exactly what the
// manager hands to a hasher. It also counts its calls.
type plainHasher struct {
	mu       sync.Mutex
	hashErr  error
	verified int
}

func (h *plainHasher) Hash(code []byte) (string, error) {
	if h.hashErr != nil {
		return "", h.hashErr
	}

	return "plain:" + string(code), nil
}

func (h *plainHasher) Verify(code []byte, hash string) (bool, error) {
	h.mu.Lock()
	h.verified++
	h.mu.Unlock()

	stored, ok := strings.CutPrefix(hash, "plain:")
	if !ok {
		return false, errHasherBroken
	}

	return stored == string(code), nil
}

func (h *plainHasher) calls() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.verified
}

func mustBackupManager(t *testing.T, opts ...BackupOption) *BackupCodeManager {
	t.Helper()

	manager, err := NewBackupCodeManager(opts...)
	require.NoError(t, err)

	return manager
}

// fastManager uses real bcrypt at its lowest cost, to keep tests quick.
func fastManager(t *testing.T, opts ...BackupOption) *BackupCodeManager {
	t.Helper()

	return mustBackupManager(t, append([]BackupOption{WithBackupHasherBcrypt(bcrypt.MinCost)}, opts...)...)
}

func mustGenerate(t *testing.T, manager *BackupCodeManager) BackupCodeSet {
	t.Helper()

	set, err := manager.Generate()
	require.NoError(t, err)

	return set
}

// mistyped returns a well-formed code that differs from code in its last
// character.
func mistyped(code string) string {
	last := "A"
	if strings.HasSuffix(code, last) {
		last = "B"
	}

	return code[:len(code)-1] + last
}

func TestBackupCodesGenerateDefaults(t *testing.T) {
	t.Parallel()

	set := mustGenerate(t, mustBackupManager(t))

	require.Len(t, set.Codes, 10)
	require.Len(t, set.Hashes, 10)

	for index, code := range set.Codes {
		// Twelve characters in groups of four, without the easily confused I, O, 0 and 1.
		assert.Regexp(t, `^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`, code)

		// Argon2id with the interactive preset: 64 MiB, one pass, four lanes.
		assert.True(t, strings.HasPrefix(set.Hashes[index], "$argon2id$v=19$m=65536,t=1,p=4$"), set.Hashes[index])
	}

	distinct := slices.Compact(slices.Sorted(slices.Values(set.Codes)))
	require.Len(t, distinct, len(set.Codes), "every code in a set must be different")
}

type drawCase struct {
	name   string
	reader io.Reader
	opts   []BackupOption
	want   string
}

func drawCases() []drawCase {
	return []drawCase{
		{name: "default format", reader: &countingReader{}, want: firstCountedCode},
		{
			name: "shorter code without groups", reader: &countingReader{},
			opts: []BackupOption{WithBackupCodeLength(8), WithBackupCodeGroupSize(0)}, want: "ABCDEFGH",
		},
		{
			name: "uneven groups", reader: &countingReader{},
			opts: []BackupOption{WithBackupCodeGroupSize(5)}, want: "ABCDE-FGHJK-LM", // cspell:disable-line
		},
		{
			name: "one group as long as the code", reader: &countingReader{},
			opts: []BackupOption{WithBackupCodeGroupSize(12)}, want: firstCountedBare,
		},
		{
			name: "lower-case alphabet is upper-cased", reader: &countingReader{},
			opts: []BackupOption{WithBackupCodeAlphabet(strings.ToLower(backupDefaultAlphabet))}, want: firstCountedCode,
		},
		{
			// With 33 symbols, bytes from 231 up are discarded: 255 and 231 are
			// skipped, 230 is the last accepted value and selects symbol 32 ("0").
			name:   "bytes that would bias the code are discarded",
			reader: io.MultiReader(bytes.NewReader([]byte{255, 231, 230}), &countingReader{}),
			opts:   []BackupOption{WithBackupCodeAlphabet(alphabet33)}, want: "0ABC-DEFG-HJKL", // cspell:disable-line
		},
	}
}

func TestBackupCodesGenerateDrawsFromTheReader(t *testing.T) {
	t.Parallel()

	for _, tt := range drawCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := append([]BackupOption{WithBackupCodeCount(1), WithBackupCodeReader(tt.reader)}, tt.opts...)

			require.Equal(t, []string{tt.want}, mustGenerate(t, fastManager(t, opts...)).Codes)
		})
	}
}

func TestBackupCodesGenerateHonoursCount(t *testing.T) {
	t.Parallel()

	for _, count := range []int{1, 20} {
		set := mustGenerate(t, fastManager(t, WithBackupCodeCount(count)))
		require.Len(t, set.Codes, count)
		require.Len(t, set.Hashes, count)
	}
}

func TestBackupCodesGenerateFailsOnBadRandomness(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		reader io.Reader
		opts   []BackupOption
	}{
		{name: "reader is empty", reader: bytes.NewReader(nil)},
		{name: "reader runs dry", reader: bytes.NewReader([]byte{1, 2, 3, 4, 5})},
		{
			// Every byte is discarded, so no code can ever be completed.
			name: "reader only produces unusable bytes", reader: constantReader(255),
			opts: []BackupOption{WithBackupCodeAlphabet(alphabet33)},
		},
		{
			// Every code comes out the same, so a second distinct one never appears.
			name: "reader only produces duplicates", reader: constantReader(0),
			opts: []BackupOption{WithBackupCodeCount(2)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			manager := fastManager(t, append([]BackupOption{WithBackupCodeReader(tt.reader)}, tt.opts...)...)

			done := make(chan error, 1)

			go func() {
				_, err := manager.Generate()
				done <- err
			}()

			select {
			case err := <-done:
				require.ErrorIs(t, err, ErrMFABackupGenerationFailed)
			case <-time.After(10 * time.Second):
				require.Fail(t, "Generate is looping on a random source that cannot satisfy it")
			}
		})
	}
}

func TestBackupCodesHashTheBareCode(t *testing.T) {
	t.Parallel()

	// A hasher must receive the code without separators and in upper case.
	// That is what v1.3.0 hashed, so stored hashes depend on it.
	manager := mustBackupManager(t, WithBackupHasher(&plainHasher{}), WithBackupCodeCount(1), WithBackupCodeReader(&countingReader{}))

	set := mustGenerate(t, manager)
	require.Equal(t, []string{"plain:" + firstCountedBare}, set.Hashes)

	index, err := manager.Verify(t.Context(), " abcd efgh-jklm ", set.Hashes) // cspell:disable-line
	require.NoError(t, err)
	require.Equal(t, 0, index)
}

func TestBackupCodesGenerateReportsHasherFailure(t *testing.T) {
	t.Parallel()

	manager := mustBackupManager(t, WithBackupHasher(&plainHasher{hashErr: errHasherBroken}))

	_, err := manager.Generate()
	require.ErrorIs(t, err, ErrMFABackupHashFailed)
	require.ErrorIs(t, err, errHasherBroken)
}

func TestBackupCodesVerifyMatchesEachCodeToItsHash(t *testing.T) {
	t.Parallel()

	manager := fastManager(t, WithBackupCodeCount(3))
	set := mustGenerate(t, manager)

	for want, code := range set.Codes {
		index, err := manager.Verify(t.Context(), code, set.Hashes)
		require.NoError(t, err)
		require.Equal(t, want, index)
	}
}

func TestBackupCodesVerifyNormalizesInput(t *testing.T) {
	t.Parallel()

	manager := fastManager(t, WithBackupCodeCount(2))
	set := mustGenerate(t, manager)
	code := set.Codes[1]

	spellings := []string{
		strings.ToLower(code),
		strings.ReplaceAll(code, "-", " "),
		strings.ReplaceAll(code, "-", ""),
		"  " + code + "\n",
	}

	for _, spelling := range spellings {
		index, err := manager.Verify(t.Context(), spelling, set.Hashes)
		require.NoError(t, err, spelling)
		require.Equal(t, 1, index, spelling)
	}
}

func TestBackupCodesVerifyRejects(t *testing.T) {
	t.Parallel()

	manager := fastManager(t, WithBackupCodeCount(1), WithBackupCodeReader(&countingReader{}))
	set := mustGenerate(t, manager)

	rejected := map[string]string{
		"wrong code":                mistyped(firstCountedCode),
		"one character short":       firstCountedBare[:11],
		"one character long":        firstCountedBare + "A",
		"character not in alphabet": "0" + firstCountedBare[1:],
		"punctuation":               "$" + firstCountedBare[1:],
		"empty string":              "",
		"only separators":           " - - ",
		"oversized":                 strings.Repeat("A", 4096),
	}

	for name, code := range rejected {
		index, err := manager.Verify(t.Context(), code, set.Hashes)
		require.ErrorIs(t, err, ErrMFAInvalidCode, name)
		require.Equal(t, noMatch, index, name)
	}

	// The right code, but nothing stored to match it against.
	for _, hashes := range [][]string{nil, {}} {
		index, err := manager.Verify(t.Context(), firstCountedCode, hashes)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
		require.Equal(t, noMatch, index)
	}
}

func TestBackupCodesVerifyDoesNotHashMalformedCodes(t *testing.T) {
	t.Parallel()

	// Hashing is the expensive part of a verification. Input that cannot be a
	// code must be turned away before it costs anything.
	hasher := &plainHasher{}
	manager := mustBackupManager(t, WithBackupHasher(hasher), WithBackupCodeCount(3))
	set := mustGenerate(t, manager)

	for _, code := range []string{firstCountedBare[:11], firstCountedBare + "A", "0" + firstCountedBare[1:], ""} {
		_, err := manager.Verify(t.Context(), code, set.Hashes)
		require.ErrorIs(t, err, ErrMFAInvalidCode)
	}

	require.Zero(t, hasher.calls())

	// A well-formed wrong code is checked against every stored hash.
	_, err := manager.Verify(t.Context(), strings.Repeat("Z", len(firstCountedBare)), set.Hashes)
	require.ErrorIs(t, err, ErrMFAInvalidCode)
	require.Equal(t, len(set.Hashes), hasher.calls())
}

func TestBackupCodesAreSpentOnceTheirHashIsRemoved(t *testing.T) {
	t.Parallel()

	manager := fastManager(t, WithBackupCodeCount(3))
	set := mustGenerate(t, manager)

	index, err := manager.Verify(t.Context(), set.Codes[2], set.Hashes)
	require.NoError(t, err)

	remaining := slices.Delete(slices.Clone(set.Hashes), index, index+1)

	index, err = manager.Verify(t.Context(), set.Codes[2], remaining)
	require.ErrorIs(t, err, ErrMFAInvalidCode, "a second use of the same code")
	require.Equal(t, noMatch, index)

	index, err = manager.Verify(t.Context(), set.Codes[0], remaining)
	require.NoError(t, err, "the other codes still work")
	require.Equal(t, 0, index)
}

func TestBackupCodesVerifyAcceptsHashesFromV130(t *testing.T) {
	t.Parallel()

	// The Argon2id parameters are read from the hash, so the lighter default
	// of this version does not invalidate codes hashed with the heavier one.
	index, err := mustBackupManager(t).Verify(t.Context(), v130ArgonCode, []string{v130ArgonHash})
	require.NoError(t, err)
	require.Equal(t, 0, index)

	bcryptManager := mustBackupManager(t, WithBackupHasherBcrypt(password.BcryptInteractiveCost))

	index, err = bcryptManager.Verify(t.Context(), v130BcryptCode, []string{v130BcryptHash})
	require.NoError(t, err)
	require.Equal(t, 0, index)
}

func TestBackupCodesVerifyWithUnreadableHash(t *testing.T) {
	t.Parallel()

	manager := fastManager(t, WithBackupCodeCount(2))
	set := mustGenerate(t, manager)

	// A corrupt hash does not block the codes that are intact.
	index, err := manager.Verify(t.Context(), set.Codes[1], []string{corruptHash, set.Hashes[0], set.Hashes[1]})
	require.NoError(t, err)
	require.Equal(t, 2, index)

	// When nothing matches, the code may belong to the hash that could not be
	// read, so it must not be reported as simply wrong.
	index, err = manager.Verify(t.Context(), mistyped(set.Codes[0]), []string{set.Hashes[0], corruptHash})
	require.ErrorIs(t, err, ErrMFABackupVerificationFailed)
	require.NotErrorIs(t, err, ErrMFAInvalidCode)
	require.Equal(t, noMatch, index)
}

func TestBackupCodesVerifyHonoursContext(t *testing.T) {
	t.Parallel()

	hasher := &plainHasher{}
	manager := mustBackupManager(t, WithBackupHasher(hasher), WithBackupCodeCount(3))
	set := mustGenerate(t, manager)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	index, err := manager.Verify(ctx, set.Codes[0], set.Hashes)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, ErrMFABackupVerificationFailed)
	require.Equal(t, noMatch, index)
	require.Zero(t, hasher.calls(), "nothing may be hashed once the context is cancelled")
}

type backupOptionCase struct {
	name    string
	opts    []BackupOption
	wantErr error
	mention string
}

func invalidBackupShapeCases() []backupOptionCase {
	const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ" // cspell:disable-line

	return []backupOptionCase{
		{"no codes", []BackupOption{WithBackupCodeCount(0)}, ErrInvalidMFAConfig, "count"},
		{"too many codes", []BackupOption{WithBackupCodeCount(21)}, ErrInvalidMFAConfig, "count"},
		{"code too short", []BackupOption{WithBackupCodeLength(7)}, ErrInvalidMFAConfig, "length"},
		{"code too long", []BackupOption{WithBackupCodeLength(33)}, ErrInvalidMFAConfig, "length"},
		{"negative group size", []BackupOption{WithBackupCodeGroupSize(-1)}, ErrInvalidMFAConfig, aboutGroup},
		{
			"group longer than the code",
			[]BackupOption{WithBackupCodeLength(8), WithBackupCodeGroupSize(9)},
			ErrInvalidMFAConfig, aboutGroup,
		},
		{
			"group longer than the code, options reversed",
			[]BackupOption{WithBackupCodeGroupSize(9), WithBackupCodeLength(8)},
			ErrInvalidMFAConfig, aboutGroup,
		},
		{"alphabet too small", []BackupOption{WithBackupCodeAlphabet(letters[:15])}, ErrInvalidMFAConfig, aboutAlphabet},
		{"blank alphabet", []BackupOption{WithBackupCodeAlphabet("  ")}, ErrInvalidMFAConfig, aboutAlphabet},
		{"repeated symbol", []BackupOption{WithBackupCodeAlphabet("A" + letters)}, ErrInvalidMFAConfig, aboutAlphabet},
		{"repeated symbol in the other case", []BackupOption{WithBackupCodeAlphabet("a" + letters)}, ErrInvalidMFAConfig, aboutAlphabet},
		{"symbol outside A-Z and 0-9", []BackupOption{WithBackupCodeAlphabet(letters + "$")}, ErrInvalidMFAConfig, aboutAlphabet},
		{"separator as a symbol", []BackupOption{WithBackupCodeAlphabet(letters + "-")}, ErrInvalidMFAConfig, aboutAlphabet},
		{"no reader", []BackupOption{WithBackupCodeReader(nil)}, ErrInvalidMFAConfig, "reader"},
		{"nil backup rate limiter", []BackupOption{WithBackupRateLimiter(nil)}, ErrInvalidMFAConfig, aboutLimiter},
	}
}

func invalidBackupHasherCases() []backupOptionCase {
	argon := WithBackupHasherArgon2id(password.Argon2idInteractive())
	fastBcrypt := WithBackupHasherBcrypt(bcrypt.MinCost)
	custom := WithBackupHasher(&plainHasher{})

	return []backupOptionCase{
		{"no hasher", []BackupOption{WithBackupHasher(nil)}, ErrInvalidMFAConfig, aboutHasher},
		{"bcrypt cost out of range", []BackupOption{WithBackupHasherBcrypt(bcrypt.MinCost - 1)}, ErrInvalidMFAConfig, "bcrypt"},
		{
			"argon2id parameters out of range",
			[]BackupOption{WithBackupHasherArgon2id(password.Argon2idParams{})},
			ErrInvalidMFAConfig, "argon2id",
		},
		{"bcrypt and argon2id together", []BackupOption{fastBcrypt, argon}, ErrMFAConflictingOptions, aboutHasher},
		{"custom hasher after a built-in one", []BackupOption{argon, custom}, ErrMFAConflictingOptions, aboutHasher},
		{"built-in hasher after a custom one", []BackupOption{custom, fastBcrypt}, ErrMFAConflictingOptions, aboutHasher},
	}
}

func TestNewBackupCodeManagerRejectsInvalidOptions(t *testing.T) {
	t.Parallel()

	for _, tt := range slices.Concat(invalidBackupShapeCases(), invalidBackupHasherCases()) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewBackupCodeManager(tt.opts...)
			requireConfigError(t, err, tt.wantErr, tt.mention)
		})
	}
}

func TestNewBackupCodeManagerAcceptsBoundaryOptions(t *testing.T) {
	t.Parallel()

	accepted := [][]BackupOption{
		{nil},
		{WithBackupCodeCount(1)},
		{WithBackupCodeCount(20)},
		{WithBackupCodeLength(8), WithBackupCodeGroupSize(8)},
		{WithBackupCodeLength(32)},
		{WithBackupCodeGroupSize(0)},
		{WithBackupCodeAlphabet(backupDefaultAlphabet[:16])},
		{WithBackupCodeAlphabet("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")}, // cspell:disable-line
	}

	for index, opts := range accepted {
		_, err := NewBackupCodeManager(opts...)
		require.NoError(t, err, "option set %d", index)
	}
}

func TestBackupCodesConcurrentUse(t *testing.T) {
	t.Parallel()

	// Run with -race: a manager is documented as safe for concurrent use.
	manager := fastManager(t, WithBackupCodeCount(2))
	set := mustGenerate(t, manager)

	const workers = 8

	indexes := make(chan int, workers)
	failures := make(chan error, 2*workers)

	var group sync.WaitGroup

	for range workers {
		group.Go(func() {
			_, err := manager.Generate()

			failures <- err

			index, err := manager.Verify(t.Context(), set.Codes[1], set.Hashes)

			failures <- err

			indexes <- index
		})
	}

	group.Wait()
	close(indexes)
	close(failures)

	for err := range failures {
		require.NoError(t, err)
	}

	for index := range indexes {
		require.Equal(t, 1, index)
	}
}
