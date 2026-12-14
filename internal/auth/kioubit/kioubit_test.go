package kioubit_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/kioubit"
)

const domain = "peer.example.test"

type signer struct {
	key *ecdsa.PrivateKey
	now time.Time
}

func newSigner(t testing.TB) *signer {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &signer{key: key, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (s *signer) token(t *testing.T, payload map[string]any) (string, string) {
	t.Helper()

	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	params := base64.StdEncoding.EncodeToString(data)
	digest := sha512.Sum512([]byte(params))
	signature, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return params, base64.StdEncoding.EncodeToString(signature)
}

func (s *signer) verifier(t *testing.T) *kioubit.Verifier {
	t.Helper()

	verifier, err := kioubit.New(&s.key.PublicKey, domain, time.Minute, func() time.Time { return s.now })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return verifier
}

func basePayload(now time.Time) map[string]any {
	return map[string]any{
		"asn":      "AS4242420090",
		"domain":   domain,
		"time":     float64(now.Unix()),
		"mnt":      []string{"EXAMPLE-MNT"},
		"allowed4": []string{"172.20.90.0/24"},
		"allowed6": "fd42:90::/48",
		"authtype": "kioubit",
	}
}

func TestVerifyValidToken(t *testing.T) {
	s := newSigner(t)
	params, signature := s.token(t, basePayload(s.now))

	claims, err := s.verifier(t).Verify(params, signature)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ASN != 4242420090 {
		t.Fatalf("ASN = %d", claims.ASN)
	}
	if len(claims.MNT) != 1 || claims.MNT[0] != "EXAMPLE-MNT" {
		t.Fatalf("MNT = %v", claims.MNT)
	}
	if len(claims.Allowed6) != 1 || claims.Allowed6[0] != "fd42:90::/48" {
		t.Fatalf("Allowed6 = %v", claims.Allowed6)
	}
}

func TestVerifyNumericASN(t *testing.T) {
	s := newSigner(t)
	payload := basePayload(s.now)
	payload["asn"] = 4242420090
	payload["mnt"] = "SINGLE-MNT"

	params, signature := s.token(t, payload)
	claims, err := s.verifier(t).Verify(params, signature)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ASN != 4242420090 || len(claims.MNT) != 1 {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestVerifyRejects(t *testing.T) {
	s := newSigner(t)
	verifier := s.verifier(t)

	validParams, validSignature := s.token(t, basePayload(s.now))

	cases := map[string]func() (string, string){
		"tampered signature": func() (string, string) {
			signature := []byte(validSignature)
			last := signature[len(signature)-1]
			signature[len(signature)-1] = last ^ 0x01
			return validParams, string(signature)
		},
		"expired": func() (string, string) {
			s.now = s.now.Add(5 * time.Minute)
			return s.token(t, basePayload(s.now.Add(-5*time.Minute)))
		},
		"wrong domain": func() (string, string) {
			payload := basePayload(s.now)
			payload["domain"] = "other.example.test"
			return s.token(t, payload)
		},
		"missing asn": func() (string, string) {
			payload := basePayload(s.now)
			delete(payload, "asn")
			return s.token(t, payload)
		},
		"bad params": func() (string, string) {
			data := []byte("{not json")
			params := base64.StdEncoding.EncodeToString(data)
			digest := sha512.Sum512([]byte(params))
			signature, _ := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
			return params, base64.StdEncoding.EncodeToString(signature)
		},
		"params not base64": func() (string, string) {
			data := []byte("plain")
			digest := sha512.Sum512([]byte("plain"))
			signature, _ := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
			return string(data), base64.StdEncoding.EncodeToString(signature)
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			s.now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			params, signature := build()
			if _, err := verifier.Verify(params, signature); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestVerifyDomainNormalization(t *testing.T) {
	s := newSigner(t)
	payload := basePayload(s.now)
	payload["domain"] = "https://peer.example.test/"
	params, signature := s.token(t, payload)

	if _, err := s.verifier(t).Verify(params, signature); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestNewRequiresKeyAndDomain(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if _, err := kioubit.New(nil, domain, 0, nil); err == nil {
		t.Fatal("expected error for nil key")
	}
	if _, err := kioubit.New(&key.PublicKey, " ", 0, nil); err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestLoadPublicKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "public.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	loaded, err := kioubit.LoadPublicKey(path)
	if err != nil || loaded == nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}

	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edKey)
	if err != nil {
		t.Fatalf("marshal ed25519: %v", err)
	}
	edPath := filepath.Join(t.TempDir(), "ed.pem")
	if err := os.WriteFile(edPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := kioubit.LoadPublicKey(edPath); err == nil {
		t.Fatal("expected non-ECDSA error")
	}
	if _, err := kioubit.LoadPublicKey(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("expected missing file error")
	}
}

func BenchmarkVerify(b *testing.B) {
	s := newSigner(b)
	payload := basePayload(s.now)
	data, _ := json.Marshal(payload)
	params := base64.StdEncoding.EncodeToString(data)
	digest := sha512.Sum512([]byte(params))
	signature, _ := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	encoded := base64.StdEncoding.EncodeToString(signature)

	verifier, err := kioubit.New(&s.key.PublicKey, domain, time.Minute, func() time.Time { return s.now })
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for range b.N {
		if _, err := verifier.Verify(params, encoded); err != nil {
			b.Fatal(err)
		}
	}
}
