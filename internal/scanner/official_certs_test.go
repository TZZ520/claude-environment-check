package scanner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"claude-environment-check/internal/model"
)

func testEnterpriseCertificate(t *testing.T, from, until time.Time) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "private-fixture.example"},
		NotBefore: from, NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEnterpriseCertificatePEM(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	valid := string(testEnterpriseCertificate(t, now.Add(-time.Hour), now.Add(time.Hour)))
	expired := string(testEnterpriseCertificate(t, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	future := string(testEnterpriseCertificate(t, now.Add(time.Hour), now.Add(2*time.Hour)))
	malformed := "-----BEGIN CERTIFICATE-----\naaa\n-----END CERTIFICATE-----\n"
	der, _ := pem.Decode([]byte(valid))
	for _, tc := range []struct {
		name, body, state      string
		count, expired, future int
	}{
		{"valid_bundle", valid + valid, "valid", 2, 0, 0},
		{"expired_bundle", expired + expired, "expired", 2, 2, 0},
		{"future", future, "not_yet_valid", 1, 0, 1},
		{"mixed", expired + valid + future, "mixed_validity", 3, 1, 1},
		{"partial", malformed + valid, "partial_pem", 1, 0, 0},
		{"truncated", valid + "-----BEGIN CERTIFICATE-----", "partial_pem", 1, 0, 0},
		{"binary", string(der.Bytes), "invalid_pem", 0, 0, 0},
		{"malformed", malformed, "invalid_pem", 0, 0, 0},
		{"private_block", valid + "-----BEGIN PRIVATE KEY-----\n" + "fixture-bytes", "partial_pem", 1, 0, 0},
		{"size", strings.Repeat("a", maxCertificateBytes+3), "size_limit", 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectCertificatePEM(strings.NewReader(tc.body), now)
			if got != (certificateObservation{tc.state, tc.count, tc.expired, tc.future}) {
				t.Errorf("结果不符：%+v", got)
			}
		})
	}
}

func TestEnterpriseCertificateFileEvidence(t *testing.T) {
	now := time.Now()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(tmp, "company.pem")
	keyPath := filepath.Join(tmp, "sign.key")
	largePath := filepath.Join(tmp, "large.pem")
	if err := os.WriteFile(certPath, testEnterpriseCertificate(t, now.Add(-time.Hour), now.Add(time.Hour)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("secret-test-key-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(largePath, bytes.Repeat([]byte{'x'}, maxCertificateBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ca, client, key, caState, clientState, keyState, pair string
		status                                                      model.Status
	}{
		{"optional", "", "", "", "unset", "unset", "unset", "not_configured", model.Pass},
		{"all", certPath, certPath, keyPath, "valid", "valid", "present", "both_configured", model.Pass},
		{"one", certPath, "", keyPath, "valid", "unset", "present", "incomplete", model.Warn},
		{"cert_only", "", certPath, "", "unset", "valid", "unset", "incomplete", model.Warn},
		{"secret_path", "", certPath, certPath, "unset", "key_path", "present", "both_configured", model.Warn},
		{"missing", filepath.Join(tmp, "404.pem"), "", "", "missing", "unset", "unset", "not_configured", model.Warn},
		{"size", largePath, "", "", "size_limit", "unset", "unset", "not_configured", model.Unknown},
		{"relative", "certificate.pem", "", "", "unsafe_path", "unset", "unset", "not_configured", model.Unknown},
		{"directory", tmp, "", "", "unsafe_path", "unset", "unset", "not_configured", model.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NODE_EXTRA_CA_CERTS", tc.ca)
			t.Setenv("CLAUDE_CODE_CLIENT_CERT", tc.client)
			t.Setenv("CLAUDE_CODE_CLIENT_KEY", tc.key)
			t.Setenv("CLAUDE_CODE_CLIENT_KEY_PASSPHRASE", "test-passphrase-for-redaction")
			c := enterpriseCertificateCheck(now)
			if c.Status != tc.status || c.Evidence["ca_state"] != tc.caState || c.Evidence["client_cert_state"] != tc.clientState || c.Evidence["key_state"] != tc.keyState || c.Evidence["pair_state"] != tc.pair {
				t.Fatalf("结果不符：%+v", c)
			}
			out, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{"company.pem", "sign.key", "secret-test-key-marker", "test-passphrase-for-redaction", "private-fixture.example", "BEGIN CERTIFICATE"} {
				if bytes.Contains(out, []byte(private)) {
					t.Fatalf("输出包含隐私数据 %q", private)
				}
			}
		})
	}
}

func TestEnterpriseCertificateRejectsSpecialPaths(t *testing.T) {
	paths := []string{"./relative.pem", "//unknown.invalid/share/path.pem"}
	if runtime.GOOS == "windows" {
		paths = append(paths, "\\\\?\\C:\\secret.pem", "\\\\.\\pipe\\service.pem", "C:\\device.pem:stream", "C:\\NUL.pem", "C:\\safe\\..\\file.pem")
	} else {
		paths = append(paths, "/dev/urandom", "/proc/self/mem", "/sys/field", "/foo/../net/server.pem")
	}
	for _, path := range paths {
		if _, state := certificateFileInfo(path); state != "unsafe_path" {
			t.Errorf("应拒绝测试路径 %q，得到 %q", path, state)
		}
	}
}
