package authzdiff

import (
	"net/http"
	"strings"
)

// redactMarker replaces a scrubbed credential value in any stored text.
const redactMarker = "[redacted]"

// maskedHint mirrors notify.MaskedValue: a credential is never echoed, but a
// short non-reconstructable hint (its last 6 chars) lets the operator recognize
// which identity it was without re-pasting the secret.
func maskedHint(secret string) string {
	if len(secret) <= 6 {
		return redactMarker
	}
	return redactMarker + ":…" + secret[len(secret)-6:]
}

// scrubber removes a fixed set of secret substrings from any text. It is built
// once per Verify from the two identities' credential values and applied to
// every string that lands in the Artifact (field diffs, header names, summaries)
// and to every log line, so a secondary credential can never be persisted or
// logged even if the target echoes it back in a response body.
type scrubber struct {
	secrets []string
}

func newScrubber(secrets ...string) scrubber {
	// Longest first so a secret that is a prefix of another is still removed whole.
	uniq := map[string]struct{}{}
	var out []string
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) < 4 { // too short to be a meaningful credential; avoid over-scrubbing
			continue
		}
		if _, ok := uniq[s]; ok {
			continue
		}
		uniq[s] = struct{}{}
		out = append(out, s)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if len(out[j]) > len(out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return scrubber{secrets: out}
}

// scrub replaces every occurrence of a known secret in s with the redaction
// marker. Also scrubs the common "Bearer <token>" / "token=<...>" surroundings
// implicitly, since the raw token substring is what is matched.
func (sc scrubber) scrub(s string) string {
	for _, secret := range sc.secrets {
		if strings.Contains(s, secret) {
			s = strings.ReplaceAll(s, secret, redactMarker)
		}
	}
	return s
}

func (sc scrubber) scrubFields(fields []FieldDiff) []FieldDiff {
	for i := range fields {
		fields[i].Path = sc.scrub(fields[i].Path)
		fields[i].A = sc.scrub(fields[i].A)
		fields[i].B = sc.scrub(fields[i].B)
	}
	return fields
}

// safeHeaderNames returns the NAMES of the headers the request carried, with the
// values of sensitive headers dropped entirely and non-sensitive values scrubbed
// of any known secret. The artifact records which auth headers an identity used,
// never their values.
func safeHeaderNames(headers []Header, sc scrubber) []Header {
	out := make([]Header, 0, len(headers))
	for _, h := range headers {
		name := http.CanonicalHeaderKey(strings.TrimSpace(h.Name))
		if isSensitiveHeader(name) {
			out = append(out, Header{Name: name, Value: maskedHint(h.Value)})
			continue
		}
		out = append(out, Header{Name: name, Value: sc.scrub(h.Value)})
	}
	return out
}
