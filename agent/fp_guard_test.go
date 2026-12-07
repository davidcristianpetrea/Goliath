package agent

import (
	"strings"
	"testing"
)

func TestAssessFalsePositiveRisk_XSSNonExecutableContentType(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Reflected XSS in /api/search",
		VulnClass: "XSS",
		Severity:  "high",
		POELevel:  3,
		Quotes:    []string{`{"query":"<script>alert(1)</script>"}`},
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{\"query\":\"<script>alert(1)</script>\"}",
		},
	})
	if !res.Downgrade || res.RiskScore < 45 {
		t.Fatalf("expected XSS on application/json to trigger downgrade, got %+v", res)
	}
}

func TestAssessFalsePositiveRisk_XSSEscapedQuote(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Reflected XSS",
		VulnClass: "Cross-Site Scripting",
		Severity:  "medium",
		POELevel:  3,
		Quotes:    []string{`&lt;script&gt;alert(1)&lt;/script&gt;`},
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n&lt;script&gt;alert(1)&lt;/script&gt;",
		},
	})
	if !res.Downgrade {
		t.Fatalf("expected HTML-escaped XSS quote to trigger downgrade, got %+v", res)
	}
}

func TestAssessFalsePositiveRisk_ValidHTMLXSSPasses(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Reflected XSS in q param",
		VulnClass: "XSS",
		Severity:  "high",
		POELevel:  3,
		Quotes:    []string{`<script>alert(document.domain)</script>`},
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<script>alert(document.domain)</script>",
		},
		BaselineBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\nhello world",
		},
	})
	if res.Downgrade {
		t.Fatalf("expected real HTML XSS to pass FP guard, got %+v", res)
	}
}

func TestAssessFalsePositiveRisk_404ErrorPageAndHeaderInflation(t *testing.T) {
	res404 := AssessFalsePositiveRisk(FPGateInput{
		Name:      "SQL Injection on /missing",
		VulnClass: "SQLi",
		Severity:  "critical",
		POELevel:  3,
		ProofBodies: []string{
			"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\nNot Found",
		},
	})
	if !res404.Downgrade {
		t.Fatalf("expected 404-only proof for SQLi to trigger downgrade, got %+v", res404)
	}

	resHdr := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Missing X-Frame-Options header",
		VulnClass: "Misconfiguration",
		Severity:  "high",
		POELevel:  3,
	})
	if !resHdr.Downgrade || len(resHdr.Reasons) == 0 || !strings.Contains(resHdr.Reasons[0], "High/Critical") {
		t.Fatalf("expected header severity inflation downgrade, got %+v", resHdr)
	}
}

func TestAssessFalsePositiveRisk_BaselineIdenticalAndSoft404AndCORS(t *testing.T) {
	resBase := AssessFalsePositiveRisk(FPGateInput{
		Name:           "IDOR on /api/profile",
		VulnClass:      "IDOR",
		Severity:       "high",
		POELevel:       3,
		ProofBodies:    []string{"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"role\":\"user\"}"},
		BaselineBodies: []string{"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"role\":\"user\"}"},
	})
	if !resBase.Downgrade {
		t.Fatalf("expected baseline-identical proof to trigger downgrade, got %+v", resBase)
	}

	resSoft := AssessFalsePositiveRisk(FPGateInput{
		Name:        "Exposed admin panel at /admin/.env",
		VulnClass:   "Information Disclosure",
		Severity:    "high",
		POELevel:    3,
		ProofBodies: []string{"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!doctype html><html><body><div id=\"root\"></div></body></html>"},
	})
	if !resSoft.Downgrade {
		t.Fatalf("expected SPA shell soft-404 to trigger downgrade, got %+v", resSoft)
	}

	resCORS := AssessFalsePositiveRisk(FPGateInput{
		Name:        "Permissive CORS wildcard",
		VulnClass:   "CORS",
		Severity:    "high",
		POELevel:    3,
		ProofBodies: []string{"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\nok"},
	})
	if !resCORS.Downgrade {
		t.Fatalf("expected wildcard CORS without credentials at high severity to trigger downgrade, got %+v", resCORS)
	}
}

func TestAssessFalsePositiveRisk_BearerCSRFFalsePositive(t *testing.T) {
	resBearer := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Missing CSRF validation on GraphQL POST",
		VulnClass: "CSRF",
		Severity:  "medium",
		POELevel:  3,
		ProofBodies: []string{
			"POST /graphql HTTP/1.1\r\nAuthorization: Bearer eyJ...\r\n\r\nHTTP/1.1 200 OK\r\n{}",
		},
	})
	if !resBearer.Downgrade {
		t.Fatalf("expected Bearer-only CSRF to trigger downgrade, got %+v", resBearer)
	}

	resCookie := AssessFalsePositiveRisk(FPGateInput{
		Name:      "CSRF on /account/email",
		VulnClass: "CSRF",
		Severity:  "medium",
		POELevel:  3,
		ProofBodies: []string{
			"POST /account/email HTTP/1.1\r\nCookie: session=abc\r\n\r\nHTTP/1.1 200 OK\r\n{}",
		},
	})
	if resCookie.Downgrade {
		t.Fatalf("expected Cookie-based CSRF NOT to trigger Bearer guard, got %+v", resCookie)
	}

	resEvidenceOnly := AssessFalsePositiveRisk(FPGateInput{
		Name:      "CSRF on GraphQL POST",
		VulnClass: "CSRF",
		Severity:  "medium",
		Evidence:  "curl -X POST https://api.example.com/graphql -H 'Authorization: Bearer eyJ...' -> 200 OK",
	})
	if !resEvidenceOnly.Downgrade {
		t.Fatalf("expected Bearer-only CSRF in Evidence text to trigger downgrade, got %+v", resEvidenceOnly)
	}
}

func TestAssessFalsePositiveRisk_ThirdPartyEmbedSSRF(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Authenticated SSRF in getLinkPreview",
		VulnClass: "SSRF",
		Severity:  "high",
		Evidence:  `iframely.net embed returned; internal URL http://169.254.169.254/latest/meta-data/ returned {"errors":[{"message":"error fetching link preview","extensions":{"error":"InternalServerError"}}]}`,
	})
	if !res.Downgrade {
		t.Fatalf("expected Iframely error-only SSRF to trigger downgrade, got %+v", res)
	}

	resReal := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Authenticated SSRF in getLinkPreview",
		VulnClass: "SSRF",
		Severity:  "high",
		Evidence:  `iframely.net absent; http://169.254.169.254/latest/meta-data/ returned ami-id: ami-0123456789abcdef0 and instance-id: i-0abc`,
	})
	if resReal.Downgrade {
		t.Fatalf("expected SSRF with real metadata body NOT to trigger downgrade, got %+v", resReal)
	}
}

func TestAssessFalsePositiveRisk_IdenticalProofBodiesPlaceholder(t *testing.T) {
	// Wolt-style: every object id returns the same byte-identical placeholder asset.
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "IDOR exposes private logo via /files/{id}/logo.gif",
		VulnClass: "IDOR",
		Severity:  "high",
		POELevel:  3,
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\n\r\nGIF89a placeholder bytes",
			"HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\n\r\nGIF89a placeholder bytes",
		},
	})
	if !res.Downgrade {
		t.Fatalf("expected identical placeholder proofs for IDOR to downgrade, got %+v", res)
	}

	// Control: genuinely different per-object responses must NOT downgrade on this basis.
	resReal := AssessFalsePositiveRisk(FPGateInput{
		Name:      "IDOR exposes other users' profile",
		VulnClass: "IDOR",
		Severity:  "high",
		POELevel:  3,
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"name\":\"Alice\",\"ssn\":\"111\"}",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":2,\"name\":\"Bob\",\"ssn\":\"222\"}",
		},
	})
	if resReal.Downgrade {
		t.Fatalf("expected distinct per-object IDOR proofs NOT to downgrade, got %+v", resReal)
	}
}

func TestAssessFalsePositiveRisk_NoImpactTokenRejectedEverywhere(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Broken access control: forged scope=* token",
		VulnClass: "Broken Access Control",
		Severity:  "high",
		POELevel:  3,
		ProofBodies: []string{
			"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":\"unauthorized\"}",
			"HTTP/1.1 415 Unsupported Media Type\r\nContent-Type: application/json\r\n\r\n{\"error\":\"unsupported\"}",
		},
	})
	if !res.Downgrade {
		t.Fatalf("expected a minted token rejected everywhere (401/415) to downgrade, got %+v", res)
	}
}

func TestAssessFalsePositiveRisk_DNSEmailHygiene(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "No DNSSEC and SPF record ends in ~all (softfail)",
		VulnClass: "Misconfiguration",
		Severity:  "high",
		POELevel:  3,
	})
	if !res.Downgrade {
		t.Fatalf("expected DNS/email hygiene at high severity to downgrade, got %+v", res)
	}

	// Control: subdomain takeover is a real issue and must NOT be downgraded by this rule.
	resTakeover := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Subdomain takeover via dangling CNAME",
		VulnClass: "Subdomain Takeover",
		Severity:  "high",
		POELevel:  3,
		ProofBodies: []string{
			"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>attacker-controlled page served from claimed bucket</html>",
		},
	})
	if resTakeover.Downgrade {
		t.Fatalf("expected subdomain takeover NOT to be downgraded as DNS hygiene, got %+v", resTakeover)
	}
}

func TestAssessFalsePositiveRisk_SelfXSS(t *testing.T) {
	res := AssessFalsePositiveRisk(FPGateInput{
		Name:      "Self-XSS in profile bio",
		VulnClass: "XSS",
		Severity:  "medium",
		Summary:   "Victim must paste the payload into their own browser devtools console to trigger.",
		POELevel:  3,
	})
	if !res.Downgrade {
		t.Fatalf("expected self-XSS to downgrade, got %+v", res)
	}
}
