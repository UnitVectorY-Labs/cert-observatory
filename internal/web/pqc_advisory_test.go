package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func generateTestCertWithSubjectAndKey(t *testing.T, subject pkix.Name, isCA bool, key any, parent *x509.Certificate, parentKey any, notBefore, notAfter time.Time) (*CertificateResult, *x509.Certificate, any) {
	t.Helper()

	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case ed25519.PrivateKey:
		pub = k.Public()
	default:
		t.Fatalf("unsupported key type %T", key)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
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
		t.Fatalf("create cert %q: %v", subject.CommonName, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert %q: %v", subject.CommonName, err)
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

func generateTestCertWithKey(t *testing.T, cn string, isCA bool, key any, parent *x509.Certificate, parentKey any, notBefore, notAfter time.Time) (*CertificateResult, *x509.Certificate, any) {
	t.Helper()
	return generateTestCertWithSubjectAndKey(t, pkix.Name{CommonName: cn}, isCA, key, parent, parentKey, notBefore, notAfter)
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

func TestPQCAdvisoryNoMatch(t *testing.T) {
	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
	rootKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	rootRes, rootCert, _ := generateTestCertWithKey(t, "Strong P-521 Root CA", true, rootKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	caRes, caCert, _ := generateTestCertWithKey(t, "Strong P-384 Intermediate CA", true, caKey, rootCert, rootKey, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "example.com", false, leafKey, caCert, caKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	repo := &mockRepository{}
	server := newTestServerWithTime(t, repo, now)
	chain := []*CertificateResult{leafRes, caRes, rootRes}
	data := buildResultsViewData(&DomainResult{Domain: "example.com", Port: 443, HasChain: true, Chain: chain}, false, false, 0, false)
	data.ChainGraph = buildChainGraph(context.Background(), repo, chain, ChainGraphFilters{})

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("HX-Request", "true")
	out := httptest.NewRecorder()
	server.renderResults(out, req, data)

	if data.PQCAdvisory != nil {
		t.Fatalf("expected nil advisory for P-521 root + P-384 CA + RSA leaf, got %+v", data.PQCAdvisory)
	}
	for _, c := range data.Chain {
		if c.PQCAdvisory != nil {
			t.Fatalf("expected nil per-cert advisory for %s, got %+v", c.SubjectCN, c.PQCAdvisory)
		}
	}
	if strings.Contains(out.Body.String(), "co-pqc-banner") || strings.Contains(out.Body.String(), "co-cert-pqc-callout") {
		t.Fatal("unexpected PQC advisory markup in rendered HTML")
	}
}

func TestPQCAdvisoryECDSAP256CABeforeAndAfterCutoff(t *testing.T) {
	baseNow := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caRes, caCert, _ := generateTestCertWithKey(t, "Legacy P-256 Root CA", true, caKey, nil, nil, baseNow.Add(-time.Hour), baseNow.Add(730*24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "p256-ca.example.com", false, leafKey, caCert, caKey, baseNow.Add(-time.Hour), baseNow.Add(365*24*time.Hour))

	tests := []struct {
		name               string
		evalTime           time.Time
		wantAfterCutoff    bool
		wantAlertClass     string
		wantTitle          string
		wantBodyContain    string
		wantCertStatus     string
		wantCertCalloutHdr string
	}{
		{
			name:               "before March 15 2027 cutoff",
			evalTime:           time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC),
			wantAfterCutoff:    false,
			wantAlertClass:     "uvy-alert--warn",
			wantTitle:          "Upcoming ECDSA P-256 CA key distrust (March 15, 2027)",
			wantBodyContain:    "Starting March 15, 2027, Google Chrome intends to stop trusting CA keys using ECDSA P-256",
			wantCertStatus:     "PQC migration",
			wantCertCalloutHdr: "Root CA key uses ECDSA P-256",
		},
		{
			name:               "exact March 15 2027 UTC cutoff",
			evalTime:           time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC),
			wantAfterCutoff:    true,
			wantAlertClass:     "uvy-alert--danger",
			wantTitle:          "ECDSA P-256 CA key untrusted in Chrome",
			wantBodyContain:    "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256",
			wantCertStatus:     "Untrusted in Chrome",
			wantCertCalloutHdr: "Root CA ECDSA P-256 key untrusted in Chrome",
		},
		{
			name:               "after March 15 2027 cutoff",
			evalTime:           time.Date(2027, time.April, 1, 8, 30, 0, 0, time.UTC),
			wantAfterCutoff:    true,
			wantAlertClass:     "uvy-alert--danger",
			wantTitle:          "ECDSA P-256 CA key untrusted in Chrome",
			wantBodyContain:    "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256",
			wantCertStatus:     "Untrusted in Chrome",
			wantCertCalloutHdr: "Root CA ECDSA P-256 key untrusted in Chrome",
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

			if data.PQCAdvisory == nil {
				t.Fatal("expected PQCAdvisory to be populated")
			}
			if data.PQCAdvisory.AfterCutoff != tc.wantAfterCutoff {
				t.Fatalf("AfterCutoff = %v, want %v", data.PQCAdvisory.AfterCutoff, tc.wantAfterCutoff)
			}
			if data.PQCAdvisory.AlertClass != tc.wantAlertClass {
				t.Fatalf("AlertClass = %q, want %q", data.PQCAdvisory.AlertClass, tc.wantAlertClass)
			}
			if data.PQCAdvisory.Title != tc.wantTitle {
				t.Fatalf("Title = %q, want %q", data.PQCAdvisory.Title, tc.wantTitle)
			}
			if len(data.PQCAdvisory.CACerts) != 1 || len(data.PQCAdvisory.ServerCerts) != 0 {
				t.Fatalf("unexpected matched certs: CA=%d Server=%d", len(data.PQCAdvisory.CACerts), len(data.PQCAdvisory.ServerCerts))
			}

			// Verify per-certificate advisory on the Root CA (and nil on the P-384 leaf).
			if data.Chain[0].PQCAdvisory != nil {
				t.Fatalf("expected nil advisory on P-384 leaf, got %+v", data.Chain[0].PQCAdvisory)
			}
			if data.Chain[1].PQCAdvisory == nil {
				t.Fatal("expected per-cert advisory on P-256 Root CA")
			}
			if data.Chain[1].PQCAdvisory.StatusLabel != tc.wantCertStatus {
				t.Fatalf("cert status = %q, want %q", data.Chain[1].PQCAdvisory.StatusLabel, tc.wantCertStatus)
			}
			if data.Chain[1].PQCAdvisory.Title != tc.wantCertCalloutHdr {
				t.Fatalf("cert callout title = %q, want %q", data.Chain[1].PQCAdvisory.Title, tc.wantCertCalloutHdr)
			}

			for _, want := range []string{
				"co-pqc-banner",
				"co-cert-pqc-callout",
				tc.wantAlertClass,
				tc.wantTitle,
				tc.wantBodyContain,
				tc.wantCertStatus,
				tc.wantCertCalloutHdr,
				"Legacy P-256 Root CA",
				chromeP256AnnouncementURL,
				mozillaP256AnnouncementURL,
				usgPQCJointStatementURL,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("rendered HTML missing %q", want)
				}
			}

			// Verify Mermaid diagram is untouched (no distrust markers added).
			if data.ChainGraph.Legend.HasDistrust {
				t.Fatal("PQC advisory must not set ChainGraph.Legend.HasDistrust")
			}
			if strings.Contains(data.ChainGraph.MermaidDiagram, "⚠ Distrusted") || strings.Contains(data.ChainGraph.MermaidDiagram, "class n0 distrust") || strings.Contains(data.ChainGraph.MermaidDiagram, "class n1 distrust") {
				t.Fatalf("PQC advisory must not alter Mermaid diagram, got:\n%s", data.ChainGraph.MermaidDiagram)
			}
		})
	}
}

func TestPQCAdvisoryServerOnlyAndCombined(t *testing.T) {
	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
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

		adv := evaluatePQCAdvisory(data, now)
		if adv == nil {
			t.Fatal("expected advisory for P-256 server cert")
		}
		if adv.HasCA || !adv.HasServer {
			t.Fatalf("expected HasCA=false HasServer=true, got HasCA=%v HasServer=%v", adv.HasCA, adv.HasServer)
		}
		if adv.AlertClass != "" {
			t.Fatalf("expected info alert class for server-only P-256, got %q", adv.AlertClass)
		}
		if adv.Title != "ECDSA P-256 server key & PQC migration advisory" {
			t.Fatalf("unexpected title %q", adv.Title)
		}
		if len(adv.Links) != 3 {
			t.Fatalf("expected 3 links (Chrome, Mozilla, USG), got %d", len(adv.Links))
		}
		if data.Chain[0].PQCAdvisory == nil || data.Chain[0].PQCAdvisory.StatusLabel != "PQC advisory" {
			t.Fatalf("expected per-cert PQC advisory on leaf, got %+v", data.Chain[0].PQCAdvisory)
		}
		if data.Chain[1].PQCAdvisory != nil {
			t.Fatalf("expected nil per-cert advisory on P-384 CA, got %+v", data.Chain[1].PQCAdvisory)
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

		adv := evaluatePQCAdvisory(data, now)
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

func TestPQCAdvisoryEd25519AndP224(t *testing.T) {
	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)

	t.Run("Ed25519 root CA and server leaf", func(t *testing.T) {
		_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, leafPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rootRes, rootCert, _ := generateTestCertWithKey(t, "Ed25519 Root CA", true, rootPriv, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		leafRes, _, _ := generateTestCertWithKey(t, "ed25519.example.com", false, leafPriv, rootCert, rootPriv, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		repo := &mockRepository{}
		server := newTestServerWithTime(t, repo, now)
		chain := []*CertificateResult{leafRes, rootRes}
		data := buildResultsViewData(&DomainResult{Domain: "ed25519.example.com", Port: 443, HasChain: true, Chain: chain}, false, false, 0, false)
		data.ChainGraph = buildChainGraph(context.Background(), repo, chain, ChainGraphFilters{})

		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("HX-Request", "true")
		out := httptest.NewRecorder()
		server.renderResults(out, req, data)
		body := out.Body.String()

		if data.PQCAdvisory == nil {
			t.Fatal("expected advisory for Ed25519 certs")
		}
		if data.PQCAdvisory.AlertClass != "uvy-alert--warn" {
			t.Fatalf("expected warn alert for Ed25519 CA, got %q", data.PQCAdvisory.AlertClass)
		}
		if data.PQCAdvisory.HasP256 || !data.PQCAdvisory.HasOtherEC {
			t.Fatalf("expected HasP256=false HasOtherEC=true, got HasP256=%v HasOtherEC=%v", data.PQCAdvisory.HasP256, data.PQCAdvisory.HasOtherEC)
		}
		if len(data.PQCAdvisory.Links) != 1 || data.PQCAdvisory.Links[0].URL != usgPQCJointStatementURL {
			t.Fatalf("expected only USG link for non-P256 match, got %+v", data.PQCAdvisory.Links)
		}
		if data.PQCAdvisory.CACerts[0].Algorithm != "Ed25519" {
			t.Fatalf("expected Ed25519 algorithm label, got %q", data.PQCAdvisory.CACerts[0].Algorithm)
		}
		if !strings.Contains(body, usgPQCJointStatementURL) {
			t.Fatal("expected USG joint statement URL in rendered HTML")
		}
		if strings.Contains(body, chromeP256AnnouncementURL) {
			t.Fatal("did not expect Chrome P-256 link when no P-256 certificate is present")
		}
		if data.Chain[1].PQCAdvisory == nil || data.Chain[1].PQCAdvisory.Title != "Root CA key uses Ed25519" {
			t.Fatalf("unexpected Root CA cert advisory: %+v", data.Chain[1].PQCAdvisory)
		}
	})

	t.Run("ECDSA P-224 server leaf only", func(t *testing.T) {
		p384CAKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p224LeafKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caRes, caCert, _ := generateTestCertWithKey(t, "P-384 CA", true, p384CAKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		leafRes, _, _ := generateTestCertWithKey(t, "p224.example.com", false, p224LeafKey, caCert, p384CAKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		data := buildResultsViewData(&DomainResult{
			Domain:   "p224.example.com",
			Port:     443,
			HasChain: true,
			Chain:    []*CertificateResult{leafRes, caRes},
		}, false, false, 0, false)

		adv := evaluatePQCAdvisory(data, now)
		if adv == nil {
			t.Fatal("expected advisory for ECDSA P-224 server leaf")
		}
		if adv.AlertClass != "" {
			t.Fatalf("expected informational alert for P-224 server-only leaf, got %q", adv.AlertClass)
		}
		if len(adv.ServerCerts) != 1 || adv.ServerCerts[0].Algorithm != "ECDSA P-224" {
			t.Fatalf("unexpected server cert entries: %+v", adv.ServerCerts)
		}
		if len(adv.Links) != 1 || adv.Links[0].URL != usgPQCJointStatementURL {
			t.Fatalf("expected only USG link, got %+v", adv.Links)
		}
	})
}

func TestClassifyPQCKeyFromRawSPKI(t *testing.T) {
	marshalSPKI := func(alg asn1.ObjectIdentifier, paramOID asn1.ObjectIdentifier) []byte {
		t.Helper()
		type algID struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		type spki struct {
			Algorithm algID
			PublicKey asn1.BitString
		}
		var param asn1.RawValue
		if len(paramOID) > 0 {
			b, err := asn1.Marshal(paramOID)
			if err != nil {
				t.Fatal(err)
			}
			param = asn1.RawValue{FullBytes: b}
		}
		raw, err := asn1.Marshal(spki{
			Algorithm: algID{Algorithm: alg, Parameters: param},
			PublicKey: asn1.BitString{Bytes: []byte{0x01, 0x02}, BitLength: 16},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	tests := []struct {
		name      string
		raw       []byte
		wantMatch bool
		wantCat   pqcKeyCategory
		wantAlg   string
	}{
		{
			name:      "DSA",
			raw:       marshalSPKI(oidPublicKeyDSA, nil),
			wantMatch: true,
			wantCat:   pqcCategoryDSA,
			wantAlg:   "DSA",
		},
		{
			name:      "Ed25519",
			raw:       marshalSPKI(oidPublicKeyEd25519, nil),
			wantMatch: true,
			wantCat:   pqcCategoryEd25519,
			wantAlg:   "Ed25519",
		},
		{
			name:      "ECDSA secp256k1",
			raw:       marshalSPKI(oidPublicKeyECDSA, oidNamedCurveSecp256k1),
			wantMatch: true,
			wantCat:   pqcCategoryOtherPrimeEC,
			wantAlg:   "ECDSA secp256k1",
		},
		{
			name:      "ECDSA P-224",
			raw:       marshalSPKI(oidPublicKeyECDSA, oidNamedCurveP224),
			wantMatch: true,
			wantCat:   pqcCategoryOtherPrimeEC,
			wantAlg:   "ECDSA P-224",
		},
		{
			name:      "ECDSA P-384 excluded",
			raw:       marshalSPKI(oidPublicKeyECDSA, oidNamedCurveP384),
			wantMatch: false,
		},
		{
			name:      "ECDSA P-521 excluded",
			raw:       marshalSPKI(oidPublicKeyECDSA, oidNamedCurveP521),
			wantMatch: false,
		},
		{
			name:      "ML-DSA-87 post-quantum excluded",
			raw:       marshalSPKI(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, nil),
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := classifyPQCKeyFromRawSPKI(tc.raw)
			if ok != tc.wantMatch {
				t.Fatalf("match = %v, want %v (got %+v)", ok, tc.wantMatch, got)
			}
			if tc.wantMatch {
				if got.Category != tc.wantCat || got.Algorithm != tc.wantAlg {
					t.Fatalf("got (%v, %q), want (%v, %q)", got.Category, got.Algorithm, tc.wantCat, tc.wantAlg)
				}
			}
		})
	}
}

func TestPQCAdvisoryTrustPathRootDisplayNameDedupAndExpiredFiltering(t *testing.T) {
	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
	p256RootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384LeafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	gsSubject := pkix.Name{
		CommonName:         "GlobalSign",
		Organization:       []string{"GlobalSign"},
		OrganizationalUnit: []string{"GlobalSign ECC Root CA - R4"},
	}
	validRoot1, validRootCert, _ := generateTestCertWithSubjectAndKey(t, gsSubject, true, p256RootKey, nil, nil, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	validRoot2, _, _ := generateTestCertWithSubjectAndKey(t, gsSubject, true, p256RootKey, nil, nil, now.Add(-2*time.Hour), now.Add(365*24*time.Hour))
	expiredRoot, _, _ := generateTestCertWithKey(t, "Expired P-256 Root", true, p256RootKey, nil, nil, now.Add(-730*24*time.Hour), now.Add(-24*time.Hour))
	leafRes, _, _ := generateTestCertWithKey(t, "trustpath.example.com", false, p384LeafKey, validRootCert, p256RootKey, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	leafView := certToViewData(leafRes)
	validRootView1 := certToViewData(validRoot1)
	validRootView2 := certToViewData(validRoot2)
	expiredRootView := certToViewData(expiredRoot)
	expiredRootView.IsExpired = true

	data := &ResultsViewData{
		Domain: "trustpath.example.com",
		Chain:  []*CertViewData{leafView},
		ChainGraph: &ChainGraphData{
			AllCerts: []*CertViewData{leafView, validRootView1, validRootView2, expiredRootView},
		},
	}

	adv := evaluatePQCAdvisory(data, now)
	if adv == nil {
		t.Fatal("expected advisory for valid P-256 root in trust path")
	}
	// Duplicate GlobalSign ECC Root CA - R4 certs should deduplicate to 1 banner entry,
	// and expired non-chain root should be excluded from the scan banner.
	if len(adv.CACerts) != 1 {
		t.Fatalf("expected exactly 1 deduplicated CA cert, got %+v", adv.CACerts)
	}
	if adv.CACerts[0].Subject != "GlobalSign ECC Root CA - R4" || adv.CACerts[0].InChain {
		t.Fatalf("unexpected trust path cert entry: %+v", adv.CACerts[0])
	}
	// Both valid root views should still receive their per-certificate advisory so
	// clicking either node in the graph displays educational guidance.
	if validRootView1.PQCAdvisory == nil || validRootView2.PQCAdvisory == nil {
		t.Fatal("expected per-certificate advisory on all matching trust-path Root CA views")
	}
}
