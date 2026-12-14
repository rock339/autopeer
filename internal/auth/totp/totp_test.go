package totp_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/totp"
)

// RFC 6238 test secret: "12345678901234567890" in base32.
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestRFC6238Vectors(t *testing.T) {
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, item := range cases {
		code, step, err := totp.Code(rfcSecret, time.Unix(item.unix, 0))
		if err != nil {
			t.Fatalf("Code(%d): %v", item.unix, err)
		}
		if code != item.want {
			t.Fatalf("Code(%d) = %s, want %s", item.unix, code, item.want)
		}
		if step != item.unix/30 {
			t.Fatalf("step(%d) = %d", item.unix, step)
		}
	}
}

func TestValidateWindowAndReplayData(t *testing.T) {
	code, step, err := totp.Code(rfcSecret, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	matched, ok, err := totp.Validate(rfcSecret, code, time.Unix(59, 0), totp.DefaultWindow)
	if err != nil || !ok || matched != step {
		t.Fatalf("current step = %d, %v, %v", matched, ok, err)
	}
	if _, ok, _ := totp.Validate(rfcSecret, code, time.Unix(89, 0), totp.DefaultWindow); !ok {
		t.Fatal("one step of skew rejected")
	}
	if _, ok, _ := totp.Validate(rfcSecret, code, time.Unix(200, 0), totp.DefaultWindow); ok {
		t.Fatal("stale code accepted")
	}
	if _, ok, _ := totp.Validate(rfcSecret, "12345", time.Unix(59, 0), totp.DefaultWindow); ok {
		t.Fatal("short code accepted")
	}
	if _, ok, _ := totp.Validate(rfcSecret, "abcdef", time.Unix(59, 0), totp.DefaultWindow); ok {
		t.Fatal("non-numeric code accepted")
	}
}

func TestSecretNormalisationAndURI(t *testing.T) {
	normalised, err := totp.NormaliseSecret(strings.ToLower("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"))
	if err != nil || normalised != rfcSecret {
		t.Fatalf("NormaliseSecret = %q, %v", normalised, err)
	}
	if _, err := totp.NormaliseSecret("not base32!"); err == nil {
		t.Fatal("invalid secret accepted")
	}

	secret, err := totp.GenerateSecret()
	if err != nil || len(secret) == 0 {
		t.Fatalf("GenerateSecret = %q, %v", secret, err)
	}
	uri := totp.URI("沐白 Peering", "alice@example.net", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("URI = %s", uri)
	}
	if !strings.Contains(uri, "issuer=") || !strings.Contains(uri, "digits=6") {
		t.Fatalf("URI missing parameters: %s", uri)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil || len(codes) != totp.RecoveryCodeCount {
		t.Fatalf("GenerateRecoveryCodes = %d, %v", len(codes), err)
	}
	pattern := regexp.MustCompile(`^[a-z0-9]{5}-[a-z0-9]{5}$`)
	seen := make(map[string]bool, len(codes))
	for _, code := range codes {
		if !pattern.MatchString(code) {
			t.Fatalf("code %q does not match the format", code)
		}
		if seen[code] {
			t.Fatalf("duplicate code %q", code)
		}
		seen[code] = true
		if normalised := totp.NormaliseRecoveryCode(strings.ToUpper(code)); len(normalised) != 10 {
			t.Fatalf("normalised %q = %q", code, normalised)
		}
	}
	if got := totp.NormaliseRecoveryCode("  AB CDE-FGHJK "); got != "abcdefghjk" {
		t.Fatalf("NormaliseRecoveryCode = %q", got)
	}
}
