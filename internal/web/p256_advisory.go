package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"time"
)

const (
	chromeP256AnnouncementURL  = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
	mozillaP256AnnouncementURL = "https://blog.mozilla.org/en/mozilla/post-quantum-transition/"
)

// chromeP256CACutoff is the date when Google Chrome intends to stop trusting
// Certification Authority (CA) keys using ECDSA P-256 (secp256r1).
var chromeP256CACutoff = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// P256AdvisoryCert identifies a single certificate in the scan that uses an
// ECDSA P-256 (secp256r1) public key.
type P256AdvisoryCert struct {
	Subject string
	Role    string
	IsCA    bool
	InChain bool
}

// P256AdvisoryViewData is the view model for the ECDSA P-256 deprecation and
// post-quantum transition banner shown on scan results.
type P256AdvisoryViewData struct {
	// AlertClass is the uvy-alert modifier class ("uvy-alert--danger",
	// "uvy-alert--warn", or empty for informational).
	AlertClass string
	// IconID is the Tabler SVG symbol ID to display.
	IconID string
	// Title is the banner heading.
	Title string
	// Summary explains the impact of the matched ECDSA P-256 key(s).
	Summary string
	// Detail provides optional secondary guidance (for example when both a
	// CA certificate and a server certificate use ECDSA P-256).
	Detail string
	// AfterCutoff indicates whether the evaluation time is on or after
	// March 15, 2027 UTC.
	AfterCutoff bool
	// HasCA indicates at least one CA certificate (intermediate or root) uses P-256.
	HasCA bool
	// HasServer indicates at least one end-entity certificate uses P-256.
	HasServer bool
	// CACerts lists matched CA certificates.
	CACerts []P256AdvisoryCert
	// ServerCerts lists matched end-entity certificates.
	ServerCerts []P256AdvisoryCert
	// ChromeURL links to Google Chrome's announcement.
	ChromeURL string
	// MozillaURL links to Mozilla's announcement.
	MozillaURL string
}

// annotateP256Advisory inspects certificates in the presented chain and active
// trust path for ECDSA P-256 (secp256r1) keys and attaches a banner model when
// any match. It intentionally does not alter the Mermaid trust-path diagram.
func (s *Server) annotateP256Advisory(data *ResultsViewData) {
	if data == nil {
		return
	}
	data.P256Advisory = evaluateP256Advisory(data, s.currentTime())
}

func evaluateP256Advisory(data *ResultsViewData, now time.Time) *P256AdvisoryViewData {
	if data == nil {
		return nil
	}

	seen := make(map[string]bool)
	var caCerts []P256AdvisoryCert
	var serverCerts []P256AdvisoryCert

	inspect := func(view *CertViewData, inChain bool) {
		if view == nil {
			return
		}
		if view.HashHex != "" {
			if seen[view.HashHex] {
				return
			}
			seen[view.HashHex] = true
		}
		// Skip expired certificates that were only discovered from the database
		// trust path (not presented by the server in the TLS handshake).
		if !inChain && view.IsExpired {
			return
		}

		cert := parseCertFromPEM(view.PEM)
		if !isECDSAP256(cert) {
			return
		}

		entry := P256AdvisoryCert{
			Subject: p256CertDisplayName(view),
			Role:    p256CertRole(view, cert, inChain),
			IsCA:    cert.IsCA,
			InChain: inChain,
		}
		if cert.IsCA {
			caCerts = append(caCerts, entry)
		} else {
			serverCerts = append(serverCerts, entry)
		}
	}

	for _, cert := range data.Chain {
		inspect(cert, true)
	}
	if data.ChainGraph != nil {
		for _, cert := range data.ChainGraph.AllCerts {
			inspect(cert, false)
		}
	}

	if len(caCerts) == 0 && len(serverCerts) == 0 {
		return nil
	}

	afterCutoff := !now.UTC().Before(chromeP256CACutoff)
	advisory := &P256AdvisoryViewData{
		AfterCutoff: afterCutoff,
		HasCA:       len(caCerts) > 0,
		HasServer:   len(serverCerts) > 0,
		CACerts:     caCerts,
		ServerCerts: serverCerts,
		ChromeURL:   chromeP256AnnouncementURL,
		MozillaURL:  mozillaP256AnnouncementURL,
	}

	if advisory.HasCA {
		if afterCutoff {
			advisory.AlertClass = "uvy-alert--danger"
			advisory.IconID = "tabler-alert-circle"
			advisory.Title = "ECDSA P-256 CA key untrusted in Chrome"
			advisory.Summary = "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256 (secp256r1) and displays a full-page interstitial for sites chaining to a P-256 CA. Mozilla is also moving away from P-256 in the Web PKI. Obtain a replacement certificate issued by a CA that does not use an ECDSA P-256 key."
		} else {
			advisory.AlertClass = "uvy-alert--warn"
			advisory.IconID = "tabler-alert-triangle"
			advisory.Title = "Upcoming ECDSA P-256 CA key distrust (March 15, 2027)"
			advisory.Summary = "One or more CA certificates in this trust path use an ECDSA P-256 (secp256r1) key. Starting March 15, 2027, Google Chrome intends to stop trusting CA keys using ECDSA P-256 and will display a full-page interstitial for affected sites. Mozilla is also evaluating interim mitigations to phase out P-256 in the Web PKI. Replace this certificate with one issued by a non-P-256 CA before March 15, 2027."
		}
		if advisory.HasServer {
			advisory.Detail = "The server certificate also uses an ECDSA P-256 key. Both Chrome and Mozilla strongly encourage migrating server keys away from ECDSA P-256."
		}
		return advisory
	}

	advisory.AlertClass = ""
	advisory.IconID = "tabler-alert-circle"
	advisory.Title = "ECDSA P-256 server key advisory"
	if afterCutoff {
		advisory.Summary = "This server certificate uses an ECDSA P-256 (secp256r1) public key. While Google Chrome’s March 15, 2027 distrust specifically targets ECDSA P-256 CA keys, both Chrome and Mozilla strongly encourage migrating server keys away from ECDSA P-256 as part of the accelerated transition away from weaker classical curves."
	} else {
		advisory.Summary = "This server certificate uses an ECDSA P-256 (secp256r1) public key. While Google Chrome’s upcoming March 15, 2027 distrust specifically targets ECDSA P-256 CA keys, both Chrome and Mozilla strongly encourage website operators to migrate server keys away from ECDSA P-256 as part of the accelerated transition away from weaker classical curves."
	}
	return advisory
}

func parseCertFromPEM(pemText string) *x509.Certificate {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

func isECDSAP256(cert *x509.Certificate) bool {
	if cert == nil || cert.PublicKeyAlgorithm != x509.ECDSA {
		return false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == elliptic.P256()
}

func p256CertDisplayName(view *CertViewData) string {
	if view.SubjectCN != "" {
		return view.SubjectCN
	}
	if view.SubjectDN != "" {
		return view.SubjectDN
	}
	return "Unknown certificate"
}

func p256CertRole(view *CertViewData, cert *x509.Certificate, inChain bool) string {
	if view.CertLabel != "" {
		return view.CertLabel
	}
	if cert.IsCA {
		if view.IsSelfSigned || isSelfSigned(cert) {
			return "Root CA"
		}
		return "Intermediate CA"
	}
	if inChain {
		return "Server Certificate"
	}
	return "End-Entity Certificate"
}
