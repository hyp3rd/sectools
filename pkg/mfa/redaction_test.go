package mfa

import (
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// secretTraces returns the forms in which the key bytes of testSecret show up
// when something prints them, in lower case. They are derived from the decoded
// bytes with the standard library alone.
func secretTraces(t *testing.T) []string {
	t.Helper()

	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(testSecret)
	require.NoError(t, err)

	head := raw[:4]

	return []string{
		strings.ToLower(testSecret[:8]),                        // the base32 text
		strings.Trim(fmt.Sprintf("%d", head), "[]"),            // decimal bytes, as %v prints them
		hex.EncodeToString(head),                               // hex, as %x prints them
		fmt.Sprintf("% x", head),                               // spaced hex
		strings.ToLower(string(raw[:5])),                       // the bytes as text, as %s prints them
		strings.Trim(fmt.Sprintf("%#v", head[:2]), "[]byte{}"), // Go syntax, as %#v prints them
	}
}

// formattingVerbs lists every way of asking fmt to print a value. Several make
// no sense for the values tested; on those fmt ignores Format and String
// methods and prints the value by reflection instead.
func formattingVerbs() []string {
	return []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "% x", "%p", "%w", "%o", "%b", "%c", "%U", "%e", "%t"}
}

// carrier is a caller's struct holding package values in unexported fields,
// where fmt cannot call their methods either.
type carrier struct {
	key     Key
	keyRef  *Key
	totp    TOTP
	totpRef *TOTP
	hotp    HOTP
	hotpRef *HOTP
}

func TestFormattingNeverShowsSecretMaterial(t *testing.T) {
	t.Parallel()

	key := mustParseKey(t, totpCanonicalURI)
	totp := mustTOTP(t, testSecret)
	hotp := mustHOTP(t, testSecret)
	held := carrier{key: *key, keyRef: key, totp: *totp, totpRef: totp, hotp: *hotp, hotpRef: hotp}

	operands := map[string]any{
		"a *Key":                  key,
		"a Key":                   *key,
		"a *TOTP":                 totp,
		"a TOTP":                  *totp,
		"an *HOTP":                hotp,
		"an HOTP":                 *hotp,
		"a struct holding them":   held,
		"a pointer to the struct": &held,
		"a slice of keys":         []Key{*key},
		"a map of verifiers":      map[string]*TOTP{testAccount: totp},
	}

	traces := secretTraces(t)

	for name, operand := range operands {
		for _, verb := range formattingVerbs() {
			output := strings.ToLower(fmt.Sprintf(verb, operand))

			for _, trace := range traces {
				assert.NotContains(t, output, trace, "%s of %s", verb, name)
			}
		}
	}
}
