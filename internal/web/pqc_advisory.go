package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

const (
	chromeP256AnnouncementURL  = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
	mozillaP256AnnouncementURL = "https://blog.mozilla.org/en/mozilla/post-quantum-transition/"
	usgPQCJointStatementURL    = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/"
)

// chromeP256CACutoff is the date when Google Chrome intends to stop trusting
// Certification Authority (CA) keys using ECDSA P-256 (secp256r1).
var chromeP256CACutoff = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

var (
	oidPublicKeyECDSA   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidPublicKeyDSA     = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidPublicKeyEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

	oidNamedCurveP192            = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}
	oidNamedCurveP224            = asn1.ObjectIdentifier{1, 3, 132, 0, 33}
	oidNamedCurveP256            = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidNamedCurveP384            = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidNamedCurveP521            = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidNamedCurveSecp256k1       = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	oidNamedCurveBrainpoolP256r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
)

// AdvisoryLink represents an authoritative external reference link in an advisory.
type AdvisoryLink struct {
	Label string
	URL   string
}

type pqcKeyCategory int

const (
	pqcCategoryNone pqcKeyCategory = iota
	pqcCategoryECDSAP256
	pqcCategoryOtherPrimeEC
	pqcCategoryEd25519
	pqcCategoryDSA
)

type pqcKeyMatch struct {
	Category  pqcKeyCategory
	Algorithm string
}

// PQCAdvisoryCert identifies a single certificate in the scan or trust path
// whose public key is flagged for accelerated post-quantum migration or CA distrust.
type PQCAdvisoryCert struct {
	Algorithm string
	Subject   string
	Role      string
	IsCA      bool
	InChain   bool
}

// CertPQCAdvisory holds per-certificate educational guidance rendered on an
// individual certificate card (including Root CAs, Intermediate CAs, and
// Server Certificates).
type CertPQCAdvisory struct {
	// StatusClass is the uvy-status modifier class ("uvy-status--danger",
	// "uvy-status--warn", or "uvy-status--info").
	StatusClass string
	// StatusLabel is the concise badge label shown in the certificate header.
	StatusLabel string
	// AlertClass is the uvy-alert modifier class ("uvy-alert--danger",
	// "uvy-alert--warn", or empty for informational).
	AlertClass string
	// IconID is the Tabler SVG symbol ID to display.
	IconID string
	// Title is the short heading for the certificate-level callout.
	Title string
	// Summary explains why this certificate's key is flagged and what migration
	// guidance applies to its role.
	Summary string
	// Links lists authoritative external sources relevant to this certificate.
	Links []AdvisoryLink
}

// PQCAdvisoryViewData is the view model for the scan-level post-quantum and
// legacy algorithm deprecation banner shown above scan results.
type PQCAdvisoryViewData struct {
	// AlertClass is the uvy-alert modifier class ("uvy-alert--danger",
	// "uvy-alert--warn", or empty for informational).
	AlertClass string
	// IconID is the Tabler SVG symbol ID to display.
	IconID string
	// Title is the banner heading.
	Title string
	// Summary explains the impact and migration guidance for matched key(s).
	Summary string
	// Detail provides optional secondary guidance (for example when both a
	// CA certificate and a server certificate match, or multiple algorithms match).
	Detail string
	// AfterCutoff indicates whether the evaluation time is on or after
	// March 15, 2027 UTC (Google Chrome's ECDSA P-256 CA distrust cutoff).
	AfterCutoff bool
	// HasCA indicates at least one CA certificate (intermediate or root) matched.
	HasCA bool
	// HasServer indicates at least one end-entity certificate matched.
	HasServer bool
	// HasP256 indicates at least one matched certificate uses ECDSA P-256.
	HasP256 bool
	// HasP256CA indicates at least one CA certificate uses ECDSA P-256.
	HasP256CA bool
	// HasDSA indicates at least one matched certificate uses DSA.
	HasDSA bool
	// HasOtherEC indicates at least one matched certificate uses Ed25519 or
	// another non-P-384/P-521 elliptic curve.
	HasOtherEC bool
	// CACerts lists matched CA certificates (deduplicated by role, algorithm, and subject).
	CACerts []PQCAdvisoryCert
	// ServerCerts lists matched end-entity certificates.
	ServerCerts []PQCAdvisoryCert
	// Links lists relevant external announcement and guidance links.
	Links []AdvisoryLink
}

type rawSPKI struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

// annotatePQCAdvisory inspects certificates in the presented chain and active
// trust path for public keys covered by browser deprecation and the December 30,
// 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography (ECDSA P-256,
// Ed25519, DSA, and other prime-field elliptic curves outside P-384/P-521).
// It populates both the top-level scan banner and per-certificate educational
// advisories (including Root CAs) without altering the Mermaid trust-path diagram.
func (s *Server) annotatePQCAdvisory(data *ResultsViewData) {
	if data == nil {
		return
	}
	data.PQCAdvisory = evaluatePQCAdvisory(data, s.currentTime())
}

func evaluatePQCAdvisory(data *ResultsViewData, now time.Time) *PQCAdvisoryViewData {
	if data == nil {
		return nil
	}

	seenHashes := make(map[string]bool)
	seenBannerKeys := make(map[string]int) // key -> index in caCerts or serverCerts
	var caCerts []PQCAdvisoryCert
	var serverCerts []PQCAdvisoryCert

	var hasP256, hasP256CA, hasDSA, hasOtherEC bool

	inspect := func(view *CertViewData, inChain bool) {
		if view == nil {
			return
		}

		cert := parseCertFromPEM(view.PEM)
		match, ok := classifyPQCKey(cert)
		if !ok {
			return
		}

		// Always attach the per-certificate educational advisory so inspecting
		// any certificate card (including Root CAs in the trust path) explains
		// the cryptographic guidance for that specific certificate.
		view.PQCAdvisory = buildCertPQCAdvisory(view, cert, match, now)

		// Deduplicate scan-level banner evaluation by certificate hash.
		if view.HashHex != "" {
			if seenHashes[view.HashHex] {
				return
			}
			seenHashes[view.HashHex] = true
		}

		// Skip expired certificates that were only discovered from the database
		// trust path (not presented by the server in the TLS handshake) so they
		// do not trigger false positives in the top-level scan banner.
		if !inChain && view.IsExpired {
			return
		}

		switch match.Category {
		case pqcCategoryECDSAP256:
			hasP256 = true
			if cert.IsCA {
				hasP256CA = true
			}
		case pqcCategoryDSA:
			hasDSA = true
		case pqcCategoryEd25519, pqcCategoryOtherPrimeEC:
			hasOtherEC = true
		}

		entry := PQCAdvisoryCert{
			Algorithm: match.Algorithm,
			Subject:   pqcCertDisplayName(view, cert),
			Role:      pqcCertRole(view, cert, inChain),
			IsCA:      cert.IsCA,
			InChain:   inChain,
		}

		// Deduplicate banner list rows that share the same role, algorithm, and
		// display name (e.g. duplicate self-signed roots or cross-signed CAs),
		// preferring InChain=true since chain certs are inspected first.
		dedupKey := fmt.Sprintf("%t|%s|%s|%s", entry.IsCA, entry.Algorithm, entry.Role, entry.Subject)
		if _, exists := seenBannerKeys[dedupKey]; exists {
			return
		}

		if cert.IsCA {
			seenBannerKeys[dedupKey] = len(caCerts)
			caCerts = append(caCerts, entry)
		} else {
			seenBannerKeys[dedupKey] = len(serverCerts)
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
	advisory := &PQCAdvisoryViewData{
		AfterCutoff: afterCutoff,
		HasCA:       len(caCerts) > 0,
		HasServer:   len(serverCerts) > 0,
		HasP256:     hasP256,
		HasP256CA:   hasP256CA,
		HasDSA:      hasDSA,
		HasOtherEC:  hasOtherEC,
		CACerts:     caCerts,
		ServerCerts: serverCerts,
		Links:       buildPQCAdvisoryLinks(hasP256),
	}

	// Case 1: One or more CA certificates use ECDSA P-256 (highest Web PKI impact:
	// Google Chrome March 15, 2027 CA distrust + Mozilla + USG PQC statement).
	if hasP256CA {
		if afterCutoff {
			advisory.AlertClass = "uvy-alert--danger"
			advisory.IconID = "tabler-alert-circle"
			advisory.Title = "ECDSA P-256 CA key untrusted in Chrome"
			advisory.Summary = "As of March 15, 2027, Google Chrome no longer trusts Certification Authority (CA) keys using ECDSA P-256 (secp256r1) and displays a full-page interstitial for sites chaining to a P-256 CA. Mozilla is also phasing out P-256 in the Web PKI, and the December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST post-quantum cryptography (PQC) standards—or P-384/P-521 as an interim step."
		} else {
			advisory.AlertClass = "uvy-alert--warn"
			advisory.IconID = "tabler-alert-triangle"
			advisory.Title = "Upcoming ECDSA P-256 CA key distrust (March 15, 2027)"
			advisory.Summary = "One or more CA certificates in this trust path use an ECDSA P-256 (secp256r1) key. Starting March 15, 2027, Google Chrome intends to stop trusting CA keys using ECDSA P-256 and will display a full-page interstitial for affected sites, and Mozilla is evaluating interim mitigations to phase out P-256. The December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) also advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST post-quantum cryptography (PQC) standards—or P-384/P-521 as an interim step."
		}
		if advisory.HasServer {
			advisory.Detail = "The server certificate also uses a flagged key algorithm. Chrome, Mozilla, and the USG Follow-Up Joint Statement advise migrating server keys away from ECDSA P-256 (and other targeted legacy algorithms) toward NIST PQC standards or approved interim curves such as P-384 or P-521."
		}
		return advisory
	}

	// Case 2: DSA or a non-P-256 USG-targeted CA key (Ed25519, ECDSA P-224, etc.).
	if hasDSA || advisory.HasCA {
		advisory.AlertClass = "uvy-alert--warn"
		advisory.IconID = "tabler-alert-triangle"
		advisory.Title = "Accelerated post-quantum cryptography (PQC) migration advisory"
		advisory.Summary = "One or more certificates in this chain or active trust path use a legacy public-key algorithm prioritized for accelerated migration in the December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST), which targets DSA and prime-field elliptic curves other than P-384 or P-521 (such as ECDSA P-256 and Ed25519). Migrate toward NIST PQC standards, or use approved interim algorithms such as ECDSA P-384 or P-521 where needed."
		if hasP256 && advisory.HasServer {
			advisory.Detail = "The server certificate uses ECDSA P-256, which Google Chrome and Mozilla also strongly encourage migrating away from."
		}
		return advisory
	}

	// Case 3: Server certificate only uses ECDSA P-256.
	if hasP256 {
		advisory.AlertClass = ""
		advisory.IconID = "tabler-alert-circle"
		advisory.Title = "ECDSA P-256 server key & PQC migration advisory"
		if afterCutoff {
			advisory.Summary = "This server certificate uses an ECDSA P-256 (secp256r1) public key. While Google Chrome’s March 15, 2027 distrust specifically targets ECDSA P-256 CA keys, Chrome and Mozilla strongly encourage migrating server keys away from ECDSA P-256, and the December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST PQC standards—or ECDSA P-384/P-521 as an interim step."
		} else {
			advisory.Summary = "This server certificate uses an ECDSA P-256 (secp256r1) public key. While Google Chrome’s upcoming March 15, 2027 distrust specifically targets ECDSA P-256 CA keys, Chrome and Mozilla strongly encourage website operators to migrate server keys away from ECDSA P-256, and the December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST PQC standards—or ECDSA P-384/P-521 as an interim step."
		}
		return advisory
	}

	// Case 4: Server certificate only uses Ed25519 or another non-P-384/P-521 EC curve.
	advisory.AlertClass = ""
	advisory.IconID = "tabler-alert-circle"
	advisory.Title = "Post-quantum cryptography (PQC) migration advisory"
	advisory.Summary = "This server certificate uses a public-key algorithm covered by the December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST), which advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 (such as ECDSA P-256 and Ed25519) toward NIST PQC standards—or ECDSA P-384/P-521 as an interim step."
	return advisory
}

func buildCertPQCAdvisory(view *CertViewData, cert *x509.Certificate, match pqcKeyMatch, now time.Time) *CertPQCAdvisory {
	if cert == nil || match.Category == pqcCategoryNone {
		return nil
	}

	afterCutoff := !now.UTC().Before(chromeP256CACutoff)
	roleTitle, roleLower := pqcCertRoleText(view, cert)

	switch match.Category {
	case pqcCategoryECDSAP256:
		links := buildPQCAdvisoryLinks(true)
		if cert.IsCA {
			if afterCutoff {
				return &CertPQCAdvisory{
					StatusClass: "uvy-status--danger",
					StatusLabel: "Untrusted in Chrome",
					AlertClass:  "uvy-alert--danger",
					IconID:      "tabler-alert-circle",
					Title:       fmt.Sprintf("%s ECDSA P-256 key untrusted in Chrome", roleTitle),
					Summary:     fmt.Sprintf("This %s uses an ECDSA P-256 (secp256r1) public key. As of March 15, 2027, Google Chrome no longer trusts ECDSA P-256 CA keys, Mozilla is phasing out P-256 in the Web PKI, and the December 30, 2026 USG Follow-Up Joint Statement advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST PQC standards—or P-384/P-521 as an interim step.", roleLower),
					Links:       links,
				}
			}
			return &CertPQCAdvisory{
				StatusClass: "uvy-status--warn",
				StatusLabel: "PQC migration",
				AlertClass:  "uvy-alert--warn",
				IconID:      "tabler-alert-triangle",
				Title:       fmt.Sprintf("%s key uses ECDSA P-256", roleTitle),
				Summary:     fmt.Sprintf("This %s uses an ECDSA P-256 (secp256r1) public key. Google Chrome intends to stop trusting ECDSA P-256 CA keys on March 15, 2027, Mozilla is evaluating interim mitigations to phase out P-256, and the December 30, 2026 USG Follow-Up Joint Statement advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST PQC standards—or P-384/P-521 as an interim step.", roleLower),
				Links:       links,
			}
		}
		return &CertPQCAdvisory{
			StatusClass: "uvy-status--info",
			StatusLabel: "PQC advisory",
			AlertClass:  "",
			IconID:      "tabler-alert-circle",
			Title:       "Server key uses ECDSA P-256",
			Summary:     "This server certificate uses an ECDSA P-256 (secp256r1) public key. While Chrome’s March 15, 2027 distrust specifically targets ECDSA P-256 CA keys, Chrome and Mozilla strongly encourage migrating server keys away from ECDSA P-256, and the December 30, 2026 USG Follow-Up Joint Statement advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 toward NIST PQC standards—or P-384/P-521 as an interim step.",
			Links:       links,
		}

	case pqcCategoryDSA:
		return &CertPQCAdvisory{
			StatusClass: "uvy-status--warn",
			StatusLabel: "PQC migration",
			AlertClass:  "uvy-alert--warn",
			IconID:      "tabler-alert-triangle",
			Title:       fmt.Sprintf("%s key uses DSA", roleTitle),
			Summary:     fmt.Sprintf("This %s uses a Digital Signature Algorithm (DSA) public key. The December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) prioritizes DSA for accelerated migration to NIST post-quantum cryptography (PQC) standards—or approved interim algorithms where needed.", roleLower),
			Links:       buildPQCAdvisoryLinks(false),
		}

	case pqcCategoryEd25519, pqcCategoryOtherPrimeEC:
		adv := &CertPQCAdvisory{
			Title:   fmt.Sprintf("%s key uses %s", roleTitle, match.Algorithm),
			Summary: fmt.Sprintf("This %s uses %s. The December 30, 2026 USG Follow-Up Joint Statement (ODNI, ONCD, NSA, CISA, and NIST) advises accelerated migration away from prime-field elliptic curves other than P-384 or P-521 (such as ECDSA P-256 and Ed25519) toward NIST post-quantum cryptography (PQC) standards—or ECDSA P-384/P-521 as an interim step.", roleLower, match.Algorithm),
			Links:   buildPQCAdvisoryLinks(false),
		}
		if cert.IsCA {
			adv.StatusClass = "uvy-status--warn"
			adv.StatusLabel = "PQC migration"
			adv.AlertClass = "uvy-alert--warn"
			adv.IconID = "tabler-alert-triangle"
		} else {
			adv.StatusClass = "uvy-status--info"
			adv.StatusLabel = "PQC advisory"
			adv.AlertClass = ""
			adv.IconID = "tabler-alert-circle"
		}
		return adv
	}

	return nil
}

func buildPQCAdvisoryLinks(includeBrowserLinks bool) []AdvisoryLink {
	links := make([]AdvisoryLink, 0, 3)
	if includeBrowserLinks {
		links = append(links,
			AdvisoryLink{Label: "Google Chrome announcement", URL: chromeP256AnnouncementURL},
			AdvisoryLink{Label: "Mozilla post-quantum transition", URL: mozillaP256AnnouncementURL},
		)
	}
	links = append(links, AdvisoryLink{
		Label: "USG Follow-Up Joint Statement (NSA)",
		URL:   usgPQCJointStatementURL,
	})
	return links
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

// classifyPQCKey checks whether a certificate's public key falls under the
// browser P-256 advisories or the December 30, 2026 USG Follow-Up Joint Statement
// (DSA, Ed25519, and prime-field elliptic curves other than P-384 or P-521).
// ECDSA P-384, ECDSA P-521, RSA, and ML-DSA keys are explicitly not flagged.
func classifyPQCKey(cert *x509.Certificate) (pqcKeyMatch, bool) {
	if cert == nil {
		return pqcKeyMatch{}, false
	}

	switch cert.PublicKeyAlgorithm {
	case x509.ECDSA:
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			switch pub.Curve {
			case elliptic.P384(), elliptic.P521():
				return pqcKeyMatch{}, false
			case elliptic.P256():
				return pqcKeyMatch{Category: pqcCategoryECDSAP256, Algorithm: "ECDSA P-256"}, true
			case elliptic.P224():
				return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA P-224"}, true
			default:
				name := pub.Curve.Params().Name
				if name != "" {
					return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA " + name}, true
				}
				return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA (non-P-384/P-521)"}, true
			}
		}
	case x509.Ed25519:
		return pqcKeyMatch{Category: pqcCategoryEd25519, Algorithm: "Ed25519"}, true
	case x509.DSA:
		return pqcKeyMatch{Category: pqcCategoryDSA, Algorithm: "DSA"}, true
	case x509.RSA:
		return pqcKeyMatch{}, false
	}

	// Fall back to raw SubjectPublicKeyInfo OIDs for curves/keys that crypto/x509
	// does not natively parse into a concrete public key type (e.g. secp256k1,
	// prime192v1, brainpoolP256r1, or unparsed DSA/Ed25519).
	return classifyPQCKeyFromRawSPKI(cert.RawSubjectPublicKeyInfo)
}

func classifyPQCKeyFromRawSPKI(raw []byte) (pqcKeyMatch, bool) {
	if len(raw) == 0 {
		return pqcKeyMatch{}, false
	}
	var spki rawSPKI
	if _, err := asn1.Unmarshal(raw, &spki); err != nil {
		return pqcKeyMatch{}, false
	}

	alg := spki.Algorithm.Algorithm
	switch {
	case alg.Equal(oidPublicKeyDSA):
		return pqcKeyMatch{Category: pqcCategoryDSA, Algorithm: "DSA"}, true
	case alg.Equal(oidPublicKeyEd25519):
		return pqcKeyMatch{Category: pqcCategoryEd25519, Algorithm: "Ed25519"}, true
	case alg.Equal(oidPublicKeyECDSA):
		if len(spki.Algorithm.Parameters.FullBytes) == 0 {
			return pqcKeyMatch{}, false
		}
		var curveOID asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curveOID); err != nil {
			return pqcKeyMatch{}, false
		}
		switch {
		case curveOID.Equal(oidNamedCurveP384), curveOID.Equal(oidNamedCurveP521):
			return pqcKeyMatch{}, false
		case curveOID.Equal(oidNamedCurveP256):
			return pqcKeyMatch{Category: pqcCategoryECDSAP256, Algorithm: "ECDSA P-256"}, true
		case curveOID.Equal(oidNamedCurveP224):
			return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA P-224"}, true
		case curveOID.Equal(oidNamedCurveP192):
			return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA P-192"}, true
		case curveOID.Equal(oidNamedCurveSecp256k1):
			return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA secp256k1"}, true
		case curveOID.Equal(oidNamedCurveBrainpoolP256r1):
			return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA brainpoolP256r1"}, true
		default:
			return pqcKeyMatch{Category: pqcCategoryOtherPrimeEC, Algorithm: "ECDSA (non-P-384/P-521)"}, true
		}
	default:
		return pqcKeyMatch{}, false
	}
}

func pqcCertDisplayName(view *CertViewData, cert *x509.Certificate) string {
	// Prefer a descriptive OU when a CA's CN is just the generic organization
	// name (for example CN=GlobalSign, OU=GlobalSign ECC Root CA - R4, O=GlobalSign).
	if cert != nil {
		cn := strings.TrimSpace(cert.Subject.CommonName)
		if cn != "" && len(cert.Subject.OrganizationalUnit) > 0 {
			ou := strings.TrimSpace(cert.Subject.OrganizationalUnit[0])
			if ou != "" && ou != cn {
				if (len(cert.Subject.Organization) > 0 && strings.EqualFold(cn, strings.TrimSpace(cert.Subject.Organization[0]))) ||
					strings.Contains(ou, cn) {
					return ou
				}
			}
		}
		if cn != "" {
			return cn
		}
		if len(cert.Subject.OrganizationalUnit) > 0 && strings.TrimSpace(cert.Subject.OrganizationalUnit[0]) != "" {
			return strings.TrimSpace(cert.Subject.OrganizationalUnit[0])
		}
	}
	if view.SubjectCN != "" {
		return view.SubjectCN
	}
	if view.SubjectDN != "" {
		return view.SubjectDN
	}
	return "Unknown certificate"
}

func pqcCertRole(view *CertViewData, cert *x509.Certificate, inChain bool) string {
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

func pqcCertRoleText(view *CertViewData, cert *x509.Certificate) (title string, lower string) {
	if cert.IsCA {
		if view.IsSelfSigned || isSelfSigned(cert) {
			return "Root CA", "root CA certificate"
		}
		return "Intermediate CA", "intermediate CA certificate"
	}
	return "Server", "server certificate"
}
