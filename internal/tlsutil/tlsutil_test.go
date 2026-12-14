package tlsutil_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/tlsutil"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	dir  string
}

func newAuthority(t *testing.T) *authority {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dn42-demo-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	dir := t.TempDir()
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", der)
	return &authority{cert: certificate, key: key, dir: dir}
}

func (a *authority) issue(t *testing.T, name string, server bool) (certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if server {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		template.DNSNames = []string{"localhost", "control"}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatalf("issue certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	certPath = filepath.Join(a.dir, name+".pem")
	keyPath = filepath.Join(a.dir, name+"-key.pem")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer func() { _ = file.Close() }()
	if err := pem.Encode(file, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		t.Fatalf("encode: %v", err)
	}
}

func TestMutualTLS(t *testing.T) {
	ca := newAuthority(t)
	serverCert, serverKey := ca.issue(t, "server", true)
	clientCert, clientKey := ca.issue(t, "client", false)

	serverConfig, err := tlsutil.Server(serverCert, serverKey, filepath.Join(ca.dir, "ca.pem"))
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	verified := false
	server := httptest.NewUnstartedServer(tlsutil.RequireClientCert(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified = r.TLS != nil && len(r.TLS.VerifiedChains) > 0
		w.WriteHeader(http.StatusNoContent)
	})))
	server.TLS = serverConfig
	server.StartTLS()
	t.Cleanup(server.Close)

	clientConfig, err := tlsutil.Client(filepath.Join(ca.dir, "ca.pem"), clientCert, clientKey, "")
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientConfig}}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("GET with client certificate: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent || !verified {
		t.Fatalf("status = %d verified = %v", response.StatusCode, verified)
	}

	noCert, err := tlsutil.Client(filepath.Join(ca.dir, "ca.pem"), "", "", "")
	if err != nil {
		t.Fatalf("Client without cert: %v", err)
	}
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: noCert}}
	response, err = anonymous.Get(server.URL)
	if err != nil {
		t.Fatalf("TLS handshake without client cert should succeed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d, want 401", response.StatusCode)
	}
}

func TestServerWithoutClientCA(t *testing.T) {
	ca := newAuthority(t)
	serverCert, serverKey := ca.issue(t, "server", true)

	config, err := tlsutil.Server(serverCert, serverKey, "")
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	if config.ClientAuth != 0 {
		t.Fatalf("ClientAuth = %v, want none", config.ClientAuth)
	}

	clientConfig, err := tlsutil.Client(filepath.Join(ca.dir, "ca.pem"), "", "", "")
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientConfig}}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = response.Body.Close()
}

func TestValidation(t *testing.T) {
	if _, err := tlsutil.Server("", "", ""); err == nil {
		t.Fatal("expected error for missing cert")
	}
	if _, err := tlsutil.Client("", "cert.pem", "", ""); err == nil {
		t.Fatal("expected error for cert without key")
	}
	if _, err := tlsutil.Client("", "", "key.pem", ""); err == nil {
		t.Fatal("expected error for key without cert")
	}
	if _, err := tlsutil.Client(filepath.Join(t.TempDir(), "missing.pem"), "", "", ""); err == nil {
		t.Fatal("expected error for missing CA")
	}
}
