package tlstest_test

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"
)

const tlstestPath = "github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"

// TestNotImportedByProductionCode lists the non-test imports of every package
// in the module, for Linux with and without the privileged tag, and fails if
// any of them is tlstest. Imports from _test.go files are not in that list, so
// tests stay free to use it.
func TestNotImportedByProductionCode(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("the go tool is needed to list imports: %v", err)
	}
	root := moduleRoot(t)

	for _, tags := range []string{"", "privileged"} {
		name := "no tags"
		if tags != "" {
			name = "tags " + tags
		}
		t.Run(name, func(t *testing.T) {
			args := []string{"list", "-e", "-f", `{{.ImportPath}} {{join .Imports " "}}`}
			if tags != "" {
				args = append(args, "-tags", tags)
			}
			args = append(args, "./...")
			cmd := exec.Command("go", args...)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go %s: %v", strings.Join(args, " "), err)
			}

			var seen int
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				seen++
				pkg, imports := fields[0], fields[1:]
				for _, imp := range imports {
					if imp == tlstestPath {
						t.Errorf("%s imports %s from non-test code; it is test support only", pkg, tlstestPath)
					}
				}
			}
			if seen < 10 {
				t.Fatalf("go list saw %d packages, want the whole module: the check is not looking at the code", seen)
			}
		})
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestPKIFilesLoadAndChain(t *testing.T) {
	p := tlstest.NewPKI(t)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.CA.PEM) {
		t.Fatal("CA PEM does not parse")
	}

	for _, tc := range []struct {
		name   string
		pair   tls.Certificate
		usage  x509.ExtKeyUsage
		serial int64
		dns    string
	}{
		{"server", loadPair(t, p.Server.Cert, p.Server.Key), x509.ExtKeyUsageServerAuth, tlstest.ServerSerial, tlstest.ServerDNS},
		{"client", loadPair(t, p.Client.Cert, p.Client.Key), x509.ExtKeyUsageClientAuth, tlstest.ClientSerial, tlstest.ClientDNS},
	} {
		leaf, err := x509.ParseCertificate(tc.pair.Certificate[0])
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if leaf.SerialNumber.Int64() != tc.serial {
			t.Errorf("%s serial = %v, want %d", tc.name, leaf.SerialNumber, tc.serial)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: tc.dns, KeyUsages: []x509.ExtKeyUsage{tc.usage}}); err != nil {
			t.Errorf("%s does not chain to the CA for %s: %v", tc.name, tc.dns, err)
		}
	}
}

func TestClientFromOtherCAIsNotTrusted(t *testing.T) {
	p := tlstest.NewPKI(t)
	f := p.ClientFromOtherCA(t)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.CA.PEM)
	pair := loadPair(t, f.Cert, f.Key)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("the other CA's client certificate verifies against the PKI's CA")
	}
	if got := mustRead(t, f.CA); string(got) != string(p.CA.PEM) {
		t.Error("the files do not trust the PKI's own CA for the server's certificate")
	}
}

func loadPair(t *testing.T, certFile, keyFile string) tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
