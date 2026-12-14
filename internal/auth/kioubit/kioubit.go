// Package kioubit verifies dn42 ASN ownership tokens signed by Kioubit.
//
// A token is a base64-encoded JSON payload plus a base64 ECDSA (ASN.1)
// signature over SHA-512 of the raw base64 string. Verification checks the
// signature, a short replay window, the deployment domain and the ASN.
package kioubit

import (
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"dn42-autopeer/internal/registry"
)

// Claims is the verified content of a token.
type Claims struct {
	ASN       uint32
	Domain    string
	IssuedAt  time.Time
	MNT       []string
	Allowed4  []string
	Allowed6  []string
	Authtype  string
	UserToken string
}

// Verifier checks tokens for one deployment domain.
type Verifier struct {
	key    *ecdsa.PublicKey
	domain string
	maxAge time.Duration
	now    func() time.Time
}

// New builds a verifier. maxAge <= 0 defaults to 60 seconds.
func New(key *ecdsa.PublicKey, domain string, maxAge time.Duration, now func() time.Time) (*Verifier, error) {
	if key == nil {
		return nil, errors.New("kioubit: public key is required")
	}
	if strings.TrimSpace(domain) == "" {
		return nil, errors.New("kioubit: domain is required")
	}
	if maxAge <= 0 {
		maxAge = 60 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{
		key:    key,
		domain: normalizeDomain(domain),
		maxAge: maxAge,
		now:    now,
	}, nil
}

// LoadPublicKey reads an ECDSA public key from a PEM file.
func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kioubit: read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("kioubit: public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("kioubit: parse public key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("kioubit: public key is not ECDSA")
	}
	return key, nil
}

// Verify validates params/signature and returns the claims.
func (v *Verifier) Verify(params, signature string) (Claims, error) {
	params = strings.TrimSpace(params)
	if params == "" {
		return Claims{}, errors.New("kioubit: empty params")
	}

	signatureBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return Claims{}, errors.New("kioubit: signature is not base64")
	}
	digest := sha512.Sum512([]byte(params))
	if !ecdsa.VerifyASN1(v.key, digest[:], signatureBytes) {
		return Claims{}, errors.New("kioubit: invalid signature")
	}

	payloadBytes, err := base64.StdEncoding.DecodeString(params)
	if err != nil {
		return Claims{}, errors.New("kioubit: params are not base64")
	}

	var payload struct {
		ASN       json.RawMessage `json:"asn"`
		Domain    string          `json:"domain"`
		Time      json.Number     `json:"time"`
		MNT       stringList      `json:"mnt"`
		Allowed4  stringList      `json:"allowed4"`
		Allowed6  stringList      `json:"allowed6"`
		Authtype  string          `json:"authtype"`
		UserToken string          `json:"user_token"`
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return Claims{}, errors.New("kioubit: params are not JSON")
	}

	issuedSeconds, err := payload.Time.Float64()
	if err != nil || issuedSeconds <= 0 {
		return Claims{}, errors.New("kioubit: token has no timestamp")
	}
	issuedAt := time.Unix(int64(issuedSeconds), 0)
	if skew := v.now().Sub(issuedAt); skew > v.maxAge || skew < -v.maxAge {
		return Claims{}, errors.New("kioubit: token has expired")
	}

	if normalizeDomain(payload.Domain) != v.domain {
		return Claims{}, errors.New("kioubit: token was issued for a different domain")
	}

	asn, err := parseASN(payload.ASN)
	if err != nil {
		return Claims{}, err
	}

	return Claims{
		ASN:       asn,
		Domain:    payload.Domain,
		IssuedAt:  issuedAt,
		MNT:       payload.MNT,
		Allowed4:  payload.Allowed4,
		Allowed6:  payload.Allowed6,
		Authtype:  payload.Authtype,
		UserToken: payload.UserToken,
	}, nil
}

func parseASN(raw json.RawMessage) (uint32, error) {
	if len(raw) == 0 {
		return 0, errors.New("kioubit: token has no ASN")
	}
	var asText string
	if err := json.Unmarshal(raw, &asText); err != nil {
		var asNumber json.Number
		if numberErr := json.Unmarshal(raw, &asNumber); numberErr != nil {
			return 0, errors.New("kioubit: token ASN is not a string or number")
		}
		asText = asNumber.String()
	}
	asn, err := registry.ParseASN(asText)
	if err != nil {
		return 0, fmt.Errorf("kioubit: invalid ASN: %w", err)
	}
	return asn, nil
}

func normalizeDomain(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	return strings.TrimSuffix(value, "/")
}

// stringList accepts a JSON string, an array of strings or null.
type stringList []string

// UnmarshalJSON implements json.Unmarshaler.
func (l *stringList) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*l = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single == "" {
			*l = nil
			return nil
		}
		*l = []string{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*l = many
	return nil
}
