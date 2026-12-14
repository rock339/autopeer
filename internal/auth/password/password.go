// Package password hashes and verifies account passwords with
// PBKDF2-HMAC-SHA256.
//
// The encoded form is self-describing:
//
//	pbkdf2-sha256$<iterations>$<base64 salt>$<base64 key>
//
// Iterations are read back from the stored value, so the cost can be raised
// later without invalidating existing passwords.
package password

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	algorithm = "pbkdf2-sha256"
	// DefaultIterations is the cost used for new hashes (OWASP 2023 guidance
	// for PBKDF2-HMAC-SHA256).
	DefaultIterations = 600_000
	// MinLength is the shortest password accepted by Validate.
	MinLength = 10
	// MaxLength bounds the input so a request cannot force unbounded work.
	MaxLength = 200

	saltLength = 16
	keyLength  = 32
)

// ErrWeak marks passwords that fail the length policy.
var ErrWeak = fmt.Errorf("password must be between %d and %d characters", MinLength, MaxLength)

// Validate applies the password policy. It only checks length; callers are
// responsible for confirmation and equality checks.
func Validate(plain string) error {
	if len(plain) < MinLength || len(plain) > MaxLength {
		return ErrWeak
	}
	return nil
}

// Hash returns the encoded hash of plain.
func Hash(plain string) (string, error) {
	if plain == "" {
		return "", errors.New("password: empty password")
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: read salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, plain, salt, DefaultIterations, keyLength)
	if err != nil {
		return "", fmt.Errorf("password: derive key: %w", err)
	}
	return strings.Join([]string{
		algorithm,
		strconv.Itoa(DefaultIterations),
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	}, "$"), nil
}

// Verify reports whether plain matches the encoded hash. Malformed hashes are
// treated as a mismatch so a corrupt row cannot authenticate anyone.
func Verify(encoded, plain string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != algorithm {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > 10_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, plain, salt, iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NeedsRehash reports whether an encoded hash uses a weaker cost than the
// current default.
func NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != algorithm {
		return true
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil {
		return true
	}
	return iterations < DefaultIterations
}
