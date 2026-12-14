// Package totp implements RFC 6238 time-based one-time passwords and the
// recovery codes that accompany them.
//
// Parameters match what mainstream authenticators assume by default:
// HMAC-SHA1, 6 digits, 30-second steps. Secrets are base32 without padding.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Digits is the number of decimal digits in a code.
	Digits = 6
	// Period is the code lifetime.
	Period = 30 * time.Second
	// SecretBytes is the entropy of a generated secret.
	SecretBytes = 20
	// DefaultWindow accepts one step of clock skew in either direction.
	DefaultWindow = 1
	// RecoveryCodeCount is how many single-use codes are issued at once.
	RecoveryCodeCount = 10
)

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// recoveryAlphabet omits characters that are easy to confuse when read aloud
// or typed from paper. It must stay 32 characters long so masking a random
// byte is unbiased.
const recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz234567890"

// GenerateSecret returns a fresh base32 secret.
func GenerateSecret() (string, error) {
	buffer := make([]byte, SecretBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("totp: read secret entropy: %w", err)
	}
	return base32NoPadding.EncodeToString(buffer), nil
}

// NormaliseSecret accepts secrets pasted with spaces or lowercase.
func NormaliseSecret(secret string) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(secret, " ", ""), "-", ""))
	if cleaned == "" {
		return "", fmt.Errorf("totp: secret is empty")
	}
	raw, err := base32NoPadding.DecodeString(cleaned)
	if err != nil || len(raw) < 10 {
		return "", fmt.Errorf("totp: secret is not valid base32")
	}
	return cleaned, nil
}

// URI builds the otpauth:// provisioning URI shown as a QR code.
func URI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", fmt.Sprintf("%d", Digits))
	query.Set("period", fmt.Sprintf("%d", int(Period/time.Second)))
	return "otpauth://totp/" + label + "?" + query.Encode()
}

// Code returns the code for the step containing at.
func Code(secret string, at time.Time) (string, int64, error) {
	normalised, err := NormaliseSecret(secret)
	if err != nil {
		return "", 0, err
	}
	step := at.UTC().Unix() / int64(Period/time.Second)
	code, err := hotp(normalised, step)
	if err != nil {
		return "", 0, err
	}
	return code, step, nil
}

// Validate checks code against the steps within window of at and returns the
// matched step. A zero step with ok=false means no match.
func Validate(secret, code string, at time.Time, window int) (int64, bool, error) {
	normalised, err := NormaliseSecret(secret)
	if err != nil {
		return 0, false, err
	}
	cleaned := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(cleaned) != Digits {
		return 0, false, nil
	}
	for _, char := range cleaned {
		if char < '0' || char > '9' {
			return 0, false, nil
		}
	}
	if window < 0 {
		window = 0
	}

	step := at.UTC().Unix() / int64(Period/time.Second)
	var matched int64
	for offset := -window; offset <= window; offset++ {
		candidate := step + int64(offset)
		if candidate < 0 {
			continue
		}
		expected, err := hotp(normalised, candidate)
		if err != nil {
			return 0, false, err
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(cleaned)) == 1 && candidate > matched {
			matched = candidate
		}
	}
	if matched == 0 {
		return 0, false, nil
	}
	return matched, true, nil
}

// GenerateRecoveryCodes returns count human-readable single-use codes.
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	codes := make([]string, 0, count)
	buffer := make([]byte, count*10)
	if _, err := rand.Read(buffer); err != nil {
		return nil, fmt.Errorf("totp: read recovery entropy: %w", err)
	}
	for index := 0; index < count; index++ {
		var builder strings.Builder
		for offset := 0; offset < 10; offset++ {
			if offset == 5 {
				builder.WriteByte('-')
			}
			// 32 divides 256, so masking is unbiased.
			builder.WriteByte(recoveryAlphabet[buffer[index*10+offset]&31])
		}
		codes = append(codes, builder.String())
	}
	return codes, nil
}

// NormaliseRecoveryCode lowercases and strips separators for comparison.
func NormaliseRecoveryCode(code string) string {
	cleaned := strings.ToLower(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func hotp(secret string, counter int64) (string, error) {
	key, err := base32NoPadding.DecodeString(secret)
	if err != nil {
		return "", fmt.Errorf("totp: decode secret: %w", err)
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(counter))

	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", truncated%1_000_000), nil
}
