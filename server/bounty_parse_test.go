package server

import (
	"testing"
)

func TestParseBountyFreeText_BumbleHackerOne(t *testing.T) {
	raw := `Bumble & Badoo Vulnerability Disclosure Program
https://hackerone.com/bumble
Rewards summary
$50 – $6,000
High-interest assets
www.bumble.com
bma.bumble.com
com.bumble.app
com.badoo.mobile
*.geneva-staging.com
Geneva staging credentials (OTP 000000 for both):
Member: +1 880 999 0001
Owner: +1 880 999 0009
Scope exclusions
Missing security headers; generic rate-limiting issues; social engineering or phishing attacks; denial-of-service.
Out of scope
*.geneva-dev.chat
`
	got := parseBountyDeterministic(raw, "auto")
	if got.Platform != "HackerOne" {
		t.Fatalf("platform = %q, want HackerOne", got.Platform)
	}
	if got.DetectedFormat != "text" {
		t.Fatalf("format = %q, want text", got.DetectedFormat)
	}
	if got.ProgramURL != "https://hackerone.com/bumble" {
		t.Fatalf("program_url = %q", got.ProgramURL)
	}
	if len(got.Credentials) < 2 || got.Credentials[0].Password != "000000" {
		t.Fatalf("expected extracted staging credentials with OTP 000000, got %+v", got.Credentials)
	}
	for _, a := range got.InScope {
		if a.Value == "hackerone.com" {
			t.Fatalf("platform boilerplate hackerone.com leaked into in_scope: %+v", got.InScope)
		}
	}
	foundOut := false
	for _, a := range got.OutOfScope {
		if a.Value == "*.geneva-dev.chat" {
			foundOut = true
		}
	}
	if !foundOut {
		t.Fatalf("expected *.geneva-dev.chat in out_of_scope, got %+v", got.OutOfScope)
	}
	if len(got.DenyConstraints) < 3 {
		t.Fatalf("expected policy deny constraints extracted, got %+v", got.DenyConstraints)
	}
}

func TestParseBountyHackerOneCSV(t *testing.T) {
	csvText := `identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags
*.acme.com,WILDCARD,Main web apps,true,true,high,high,high,critical,
internal.acme.com,URL,Out of scope internal,false,false,none,none,none,none,
com.acme.mobile,GOOGLE_PLAY_APP_ID,Android app,true,true,high,high,high,high,
`
	got := parseBountyDeterministic(csvText, "auto")
	if got.DetectedFormat != "h1_csv" {
		t.Fatalf("format = %q, want h1_csv", got.DetectedFormat)
	}
	if len(got.InScope) != 2 || len(got.OutOfScope) != 1 {
		t.Fatalf("unexpected scope split in=%+v out=%+v", got.InScope, got.OutOfScope)
	}
	if got.InScope[0].Kind != "wildcard" || got.InScope[1].Kind != "mobile" {
		t.Fatalf("unexpected kinds: %+v", got.InScope)
	}
	if got.OutOfScope[0].Value != "internal.acme.com" {
		t.Fatalf("unexpected out_of_scope: %+v", got.OutOfScope)
	}
}

func TestParseBountyBurpJSON(t *testing.T) {
	burp := `{
  "target": {
    "scope": {
      "advanced_mode": true,
      "include": [{"enabled": true, "host": "^api\\.example\\.com$"}, {"enabled": true, "host": "^.*\\.staging\\.example\\.com$"}],
      "exclude": [{"enabled": true, "host": "^status\\.example\\.com$"}]
    }
  }
}`
	got := parseBountyDeterministic(burp, "auto")
	if got.DetectedFormat != "burp_json" {
		t.Fatalf("format = %q, want burp_json", got.DetectedFormat)
	}
	if len(got.InScope) != 2 || got.InScope[0].Value != "api.example.com" || got.InScope[1].Value != "*.staging.example.com" {
		t.Fatalf("unexpected burp in_scope: %+v", got.InScope)
	}
	if len(got.OutOfScope) != 1 || got.OutOfScope[0].Value != "status.example.com" {
		t.Fatalf("unexpected burp out_of_scope: %+v", got.OutOfScope)
	}
}
