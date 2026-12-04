package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func generateTestCertWithKey(t *testing.T, cn string, isCA bool, key any, parent *x509.Certificate, parentKey any, notBefore, notAfter time.Time) (*CertificateResult, *x509.Certificate, any) {
	t.Helper()

	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	default:
		t.Fatalf("unsupported key type %T", key)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}

	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, pub, signerKey)
	if err != nil {
		t.Fatalf("create cert %q: %v", cn, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert %q: %v", cn, err)
	}
	hash := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return &CertificateResult{
		CertHash:  hash[:],
		DER:       der,
		PEM:       string(pemBytes),
		Subject:   parsed.Subject.String(),
		Issuer:    parsed.Issuer.String(),
		NotBefore: parsed.NotBefore,
		NotAfter:  parsed.NotAfter,
		SKI:       parsed.SubjectKeyId,
		AKI:       parsed.AuthorityKeyId,
		Parsed:    parsed,
	}, parsed, key
}

func newTestServerWithTime(t *testing.T, repo Repository, now time.Time) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := New(cfg, repo, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	s.now = func() time.Time { return now }
	return s
}

func TestP256AdvisoryNoMatch(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	caRes, caCert, _ := generateTestCertWithKey(t, "Strong P-384 Root CA", true, caKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "example.com", false, leafKey, caCert, caKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	repo := &mockRepository{}
	server := newTestServerWithTime(t, repo, now)
	chain := []*CertificateResult{leafRes, caRes}
	data := buildResultsViewData(&DomainResult{Domain: "example.com", Port: 443, HasChain: true, Chain: chain}, false, false, 0, false)
	data.ChainGraph = buildChainGraph(context.Background(), repo, chain, ChainGraphFilters{})

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("HX-Request", "true")
	out := httptest.NewRecorder()
	server.renderResults(out, req, data)

	if data.P256Advisory != nil {
		t.Fatalf("expected nil advisory for P-384 CA + RSA leaf, got %+v", data.P256Advisory)
	}
	if strings.Contains(out.Body.String(), "co-p256-banner") {
		t.Fatal("unexpected P-256 banner in rendered HTML")
	}
}

func TestP256AdvisoryCABeforeAndAfterCutoff(t *testing.T) {
	baseNow := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caRes, caCert, _ := generateTestCertWithKey(t, "Legacy P-256 Intermediate CA", true, caKey, nil, nil, baseNow.Add(-time.Hour), baseNow.Add(730*24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "p256-ca.example.com", false, leafKey, caCert, caKey, baseNow.Add(-time.Hour), baseNow.Add(365*24*time.Hour))

	tests := []struct {
		name            string
		evalTime        time.Time
		wantAfterCutoff bool
		wantAlertClass  string
		wantTitle       string
		wantBodyContain string
	}{
		{
			name:            "before March 15 2027 cutoff",
			evalTime:        time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC),
			wantAfterCutoff: false,
			wantAlertClass:  "uvy-alert--warn",
			wantTitle:       "Upcoming ECDSA P-256 CA key distrust (March 15, 2027)",
			wantBodyContain: "Starting March 15, 2027, Google Chrome intends to stop trusting CA keys using ECDSA P-256",
		},
		{
			name:            "exact March 15 2027 UTC cutoff",
			evalTime:        time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC),
			wantAfterCutoff: true,
			wantAlertClass:  "uvy-alert--danger",
			wantTitle:       "ECDSA P-256 CA key untrusted in Chrome",
			wantBodyContain: "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256",
		},
		{
			name:            "after March 15 2027 cutoff",
			evalTime:        time.Date(2027, time.April, 1, 8, 30, 0, 0, time.UTC),
			wantAfterCutoff: true,
			wantAlertClass:  "uvy-alert--danger",
			wantTitle:       "ECDSA P-256 CA key untrusted in Chrome",
			wantBodyContain: "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockRepository{}
			server := newTestServerWithTime(t, repo, tc.evalTime)
			chain := []*CertificateResult{leafRes, caRes}
			data := buildResultsViewData(&DomainResult{Domain: "p256-ca.example.com", Port: 443, HasChain: true, Chain: chain}, false, false, 0, false)
			data.ChainGraph = buildChainGraph(context.Background(), repo, chain, ChainGraphFilters{})

			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("HX-Request", "true")
			out := httptest.NewRecorder()
			server.renderResults(out, req, data)
			body := out.Body.String()

			if data.P256Advisory == nil {
				t.Fatal("expected P256Advisory to be populated")
			}
			if data.P256Advisory.AfterCutoff != tc.wantAfterCutoff {
				t.Fatalf("AfterCutoff = %v, want %v", data.P256Advisory.AfterCutoff, tc.wantAfterCutoff)
			}
			if data.P256Advisory.AlertClass != tc.wantAlertClass {
				t.Fatalf("AlertClass = %q, want %q", data.P256Advisory.AlertClass, tc.wantAlertClass)
			}
			if data.P256Advisory.Title != tc.wantTitle {
				t.Fatalf("Title = %q, want %q", data.P256Advisory.Title, tc.wantTitle)
			}
			if len(data.P256Advisory.CACerts) != 1 || len(data.P256Advisory.ServerCerts) != 0 {
				t.Fatalf("unexpected matched certs: CA=%d Server=%d", len(data.P256Advisory.CACerts), len(data.P256Advisory.ServerCerts))
			}

			for _, want := range []string{
				"co-p256-banner",
				tc.wantAlertClass,
				tc.wantTitle,
				tc.wantBodyContain,
				"Legacy P-256 Intermediate CA",
				chromeP256AnnouncementURL,
				mozillaP256AnnouncementURL,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("rendered HTML missing %q", want)
				}
			}

			// Verify Mermaid diagram is untouched (no distrust markers added).
			if data.ChainGraph.Legend.HasDistrust {
				t.Fatal("P-256 advisory must not set ChainGraph.Legend.HasDistrust")
			}
			if strings.Contains(data.ChainGraph.MermaidDiagram, "⚠ Distrusted") || strings.Contains(data.ChainGraph.MermaidDiagram, "class n0 distrust") || strings.Contains(data.ChainGraph.MermaidDiagram, "class n1 distrust") {
				t.Fatalf("P-256 advisory must not alter Mermaid diagram, got:\n%s", data.ChainGraph.MermaidDiagram)
			}
		})
	}
}

func TestP256AdvisoryServerOnlyAndCombined(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	p384CAKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256LeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	p384CARes, p384CACert, _ := generateTestCertWithKey(t, "P-384 CA", true, p384CAKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	leafUnderP384, _, _ := generateTestCertWithKey(t, "leaf-only.example.com", false, p256LeafKey, p384CACert, p384CAKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	t.Run("server leaf P-256 only", func(t *testing.T) {
		data := buildResultsViewData(&DomainResult{
			Domain:   "leaf-only.example.com",
			Port:     443,
			HasChain: true,
			Chain:    []*CertificateResult{leafUnderP384, p384CARes},
		}, false, false, 0, false)

		adv := evaluateP256Advisory(data, now)
		if adv == nil {
			t.Fatal("expected advisory for P-256 server cert")
		}
		if adv.HasCA || !adv.HasServer {
			t.Fatalf("expected HasCA=false HasServer=true, got HasCA=%v HasServer=%v", adv.HasCA, adv.HasServer)
		}
		if adv.AlertClass != "" {
			t.Fatalf("expected info alert class for server-only P-256, got %q", adv.AlertClass)
		}
		if adv.Title != "ECDSA P-256 server key advisory" {
			t.Fatalf("unexpected title %q", adv.Title)
		}
	})

	t.Run("both CA and server P-256", func(t *testing.T) {
		p256CARes, p256CACert, _ := generateTestCertWithKey(t, "P-256 Root CA", true, p256CAKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		leafUnderP256, _, _ := generateTestCertWithKey(t, "both.example.com", false, p256LeafKey, p256CACert, p256CAKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		data := buildResultsViewData(&DomainResult{
			Domain:   "both.example.com",
			Port:     443,
			HasChain: true,
			Chain:    []*CertificateResult{leafUnderP256, p256CARes},
		}, false, false, 0, false)

		adv := evaluateP256Advisory(data, now)
		if adv == nil {
			t.Fatal("expected advisory")
		}
		if !adv.HasCA || !adv.HasServer {
			t.Fatalf("expected HasCA=true HasServer=true, got HasCA=%v HasServer=%v", adv.HasCA, adv.HasServer)
		}
		if adv.Detail == "" {
			t.Fatal("expected secondary detail when both CA and server use P-256")
		}
		if len(adv.CACerts) != 1 || len(adv.ServerCerts) != 1 {
			t.Fatalf("expected 1 CA and 1 server cert, got %d CA and %d server", len(adv.CACerts), len(adv.ServerCerts))
		}
	})
}

func TestP256AdvisoryTrustPathRootAndExpiredFiltering(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	p256RootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384LeafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	validRoot, validRootCert, _ := generateTestCertWithKey(t, "Valid P-256 Root", true, p256RootKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	expiredRoot, _, _ := generateTestCertWithKey(t, "Expired P-256 Root", true, p256RootKey, nil, nil, now.Add(-730*24*time.Hour), now.Add(-24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "trustpath.example.com", false, p384LeafKey, validRootCert, p256RootKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	leafView := certToViewData(leafRes)
	validRootView := certToViewData(validRoot)
	expiredRootView := certToViewData(expiredRoot)
	expiredRootView.IsExpired = true

	data := &ResultsViewData{
		Domain: "trustpath.example.com",
		Chain:  []*CertViewData{leafView},
		ChainGraph: &ChainGraphData{
			AllCerts: []*CertViewData{leafView, validRootView, expiredRootView},
		},
	}

	adv := evaluateP256Advisory(data, now)
	if adv == nil {
		t.Fatal("expected advisory for valid P-256 root in trust path")
	}
	if len(adv.CACerts) != 1 {
		t.Fatalf("expected exactly 1 CA cert (valid root only), got %+v", adv.CACerts)
	}
	if adv.CACerts[0].Subject != "Valid P-256 Root" || adv.CACerts[0].InChain {
		t.Fatalf("unexpected trust path cert entry: %+v", adv.CACerts[0])
	}
}
