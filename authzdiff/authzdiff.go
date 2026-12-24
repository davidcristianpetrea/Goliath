// Package authzdiff is Goliath's first-class verification primitive for the
// access-control / broken-object-level-authorization (IDOR / BAC) finding class
// (IMPROVEMENTS.md I-18).
//
// Unlike every other proven class, an access-control finding cannot be proven by
// a single captured exchange: its proof is intrinsically a COMPARISON. The same
// captured request is replayed under two operator-provided identities (two auth
// tokens / cookie sets, or authenticated-vs-anonymous) through the recording
// proxy, and the two exchanges are compared for a privilege delta. A genuine
// delta corroborates the finding; "both identities received the same protected
// resource" is a non-corroborating / likely-false-positive signal.
//
// SECURITY CONTRACT (non-negotiable):
//
//   - Secondary credentials are NEVER persisted by this primitive. Identity
//     secrets (Authorization / Cookie header values) are applied only to the
//     in-flight replay and are scrubbed from every Artifact, field diff and log
//     line (see redact.go). This package adds NO secret store of its own; the
//     operator sources identities from the existing task-credential vault
//     (db/task_credentials.go, sealed at rest) or supplies them at invocation.
//   - Replays go ONLY through the recording proxy and ONLY after the target gate
//     has approved the URL (see Verify / the Gate interface). The primitive never
//     dials outside the gate.
//   - The result is fed into the verification gate as CORROBORATION only. It
//     never auto-submits anything and never auto-marks a finding verified; the
//     existing gate's other conditions still decide the verdict.
package authzdiff

import (
	"encoding/base64"
	"net/http"
	"strings"
)

// IdentityClass is a bounded label used in metrics, traces and artifacts. It is
// NEVER the secret itself — only a class name drawn from a small fixed set.
type IdentityClass string

const (
	// IdentityPrimary is the identity expected to be authorized for the resource.
	IdentityPrimary IdentityClass = "primary"
	// IdentitySecondary is the second authenticated identity (another user), the
	// one an IDOR / BAC finding claims should or should not reach the resource.
	IdentitySecondary IdentityClass = "secondary"
	// IdentityAnonymous carries no credentials: the authenticated-vs-anonymous case.
	IdentityAnonymous IdentityClass = "anonymous"
)

func (c IdentityClass) valid() bool {
	switch c {
	case IdentityPrimary, IdentitySecondary, IdentityAnonymous:
		return true
	}
	return false
}

// Header is one request/response header line, kept as a list so order and
// duplicates survive (mirrors traffic.ReplayHeader).
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Identity is one operator-supplied identity a captured request is replayed
// under. SetHeaders are applied to the replay (e.g. this identity's Authorization
// or Cookie); StripHeaders are removed before replay (e.g. the captured request's
// own auth headers for the anonymous identity). The values of SetHeaders — and
// of any sensitive header on the captured request — are SECRETS: they reach the
// target but are scrubbed from every artifact and log (see secretValues).
type Identity struct {
	// Class is a bounded label for metrics/trace; it is not a secret.
	Class IdentityClass
	// SetHeaders override/add request headers for this identity's replay.
	SetHeaders []Header
	// StripHeaders are request header names removed before this identity's replay
	// (case-insensitive). The anonymous identity strips the captured auth headers.
	StripHeaders []string
}

// secretValues returns the identity's credential-bearing header values AND the
// secrets derived from them — the bare token (the part after a "Bearer "/"Basic "
// scheme) and, for HTTP Basic, the decoded password — so a response that echoes
// the bare token or the password (not only the full Authorization value) is still
// scrubbed from every stored artifact, field diff and trace (L-5). An anonymous
// identity has none.
func (id Identity) secretValues() []string {
	var out []string
	for _, h := range id.SetHeaders {
		v := strings.TrimSpace(h.Value)
		if v == "" || !isSensitiveHeader(h.Name) {
			continue
		}
		out = append(out, h.Value)
		out = append(out, derivedSecrets(h.Value)...)
	}
	return out
}

// derivedSecrets pulls the additional secret substrings out of a credential
// header value: the bare token after an auth scheme, and (for Basic) the decoded
// password. The full value is scrubbed by the caller; this adds the forms a
// target might echo back without the surrounding scheme/base64.
func derivedSecrets(headerValue string) []string {
	headerValue = strings.TrimSpace(headerValue)
	i := strings.IndexByte(headerValue, ' ')
	if i <= 0 {
		return nil
	}
	scheme := headerValue[:i]
	token := strings.TrimSpace(headerValue[i+1:])
	if token == "" {
		return nil
	}
	out := []string{token}
	if strings.EqualFold(scheme, "Basic") {
		if dec, err := base64.StdEncoding.DecodeString(token); err == nil {
			if j := strings.IndexByte(string(dec), ':'); j >= 0 {
				if pw := strings.TrimSpace(string(dec[j+1:])); pw != "" {
					out = append(out, pw)
				}
			}
		}
	}
	return out
}

// sensitiveHeaders are request headers whose VALUES are treated as credentials:
// never stored in an artifact, never logged. Response Set-Cookie is included so a
// login-style response body/header cannot leak a freshly minted session either.
var sensitiveHeaders = map[string]bool{
	"Authorization":       true,
	"Proxy-Authorization": true,
	"Cookie":              true,
	"Set-Cookie":          true,
	"X-Api-Key":           true,
	"X-Auth-Token":        true,
	"X-Csrf-Token":        true,
	"X-Xsrf-Token":        true,
	"X-Access-Token":      true,
	"Api-Key":             true,
}

func isSensitiveHeader(name string) bool {
	return sensitiveHeaders[http.CanonicalHeaderKey(strings.TrimSpace(name))]
}

func httpCanonical(name string) string {
	return http.CanonicalHeaderKey(strings.TrimSpace(name))
}

// CapturedRequest is the request replayed under each identity, taken from a
// bound finding's captured traffic. Body is the raw request body.
type CapturedRequest struct {
	Method  string
	URL     string
	Headers []Header
	Body    []byte
}

// applyIdentity returns the request headers for one identity's replay: the
// captured headers with the identity's StripHeaders removed and its SetHeaders
// applied (replacing any existing header of the same name). The captured
// request's own auth headers survive for the primary/secondary identities only
// when the identity does not override or strip them.
func (r CapturedRequest) applyIdentity(id Identity) []Header {
	strip := map[string]bool{}
	for _, name := range id.StripHeaders {
		strip[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
	}
	override := map[string]bool{}
	for _, h := range id.SetHeaders {
		override[http.CanonicalHeaderKey(strings.TrimSpace(h.Name))] = true
	}
	out := make([]Header, 0, len(r.Headers)+len(id.SetHeaders))
	for _, h := range r.Headers {
		c := http.CanonicalHeaderKey(strings.TrimSpace(h.Name))
		if strip[c] || override[c] {
			continue
		}
		out = append(out, h)
	}
	out = append(out, id.SetHeaders...)
	return out
}

// Exchange is the captured response of one identity's replay. BodyLen is the
// full captured length (it may exceed len(Body) when the proxy truncated the
// stored body); the comparison uses BodyLen for the length delta and Body for
// the field diff.
type Exchange struct {
	Status      int
	BodyLen     int
	Body        []byte
	ContentType string
}

func statusOK(code int) bool { return code >= 200 && code < 300 }
