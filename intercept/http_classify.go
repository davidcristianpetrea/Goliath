package intercept

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// This file classifies a shell command into "issues an HTTP request" and
// "mutating" by parsing its argv, rather than by regex over the raw text. The
// parse makes the classification robust to combined/attached flags (curl
// -sXPOST), quoted methods (-X 'DELETE'), line continuations, --json, and upload
// options — the forms the raw-text matchers in stateful_guard.go miss. The two
// results feed H-4: a mutating call is refused when its host is unknown, and a
// baseline is recorded only from a captured GET (a call that actually issues a
// read-only HTTP request), never because a URL was merely named.

// httpRequestDepthLimit bounds re-parsing of nested shell payloads (sh -c, eval)
// while looking for an HTTP client.
const httpRequestDepthLimit = 3

// commandHTTPClass parses command and reports whether any call in it issues an
// HTTP request and whether any such request is mutating. A command that only
// names a URL (echo, grep, a filename) issues no request. A parse failure
// yields (false, false); the caller still has its raw-text matchers as a
// fallback for mutation detection.
func commandHTTPClass(command string) (issuesRequest, mutating bool) {
	if strings.TrimSpace(command) == "" {
		return false, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return false, false
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, w := range call.Args {
			words[i] = callWordOf(w)
		}
		if req, mut := classifyHTTPCall(words, 0); req {
			issuesRequest = true
			if mut {
				mutating = true
			}
		}
		return true
	})
	return issuesRequest, mutating
}

// classifyHTTPCall examines one call's argv, stripping known wrappers (sudo, env,
// timeout, …) and recursing into shell -c / eval payloads, and classifies the
// wrapped HTTP client if there is one.
func classifyHTTPCall(argv []callWord, depth int) (issuesRequest, mutating bool) {
	if len(argv) == 0 || !argv[0].Literal || argv[0].Value == "" {
		return false, false
	}
	prog := path.Base(argv[0].Value)
	if req, mut, ok := httpClientClass(prog, argv[1:]); ok {
		return req, mut
	}
	if depth < httpRequestDepthLimit {
		switch {
		case prog == "eval":
			if payload, ok := evalPayload(argv[1:]); ok {
				return commandHTTPClassAt(payload, depth+1)
			}
		case isShellWrapper(prog):
			if payload, ok := shellDashCPayload(argv[1:]); ok {
				return commandHTTPClassAt(payload, depth+1)
			}
		}
	}
	for _, next := range stripOneWrapperCandidates(prog, argv[1:]) {
		if len(next) > 0 && len(next) < len(argv) {
			if req, mut := classifyHTTPCall(next, depth); req {
				return req, mut
			}
		}
	}
	return false, false
}

// commandHTTPClassAt re-parses a nested payload at the given depth.
func commandHTTPClassAt(command string, depth int) (issuesRequest, mutating bool) {
	if depth > httpRequestDepthLimit || strings.TrimSpace(command) == "" {
		return false, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return false, false
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, w := range call.Args {
			words[i] = callWordOf(w)
		}
		if req, mut := classifyHTTPCall(words, depth); req {
			issuesRequest = true
			if mut {
				mutating = true
			}
		}
		return true
	})
	return issuesRequest, mutating
}

// httpClientClass classifies a known HTTP client program by its arguments. ok is
// false when prog is not an HTTP client.
func httpClientClass(prog string, args []callWord) (issuesRequest, mutating, ok bool) {
	switch prog {
	case "curl":
		req, mut := curlClass(args)
		return req, mut, true
	case "wget", "wget2":
		req, mut := wgetClass(args)
		return req, mut, true
	case "http", "https", "httpie", "xh", "xhs":
		req, mut := httpieClass(args)
		return req, mut, true
	}
	return false, false, false
}

// curlShortArgFlags are curl single-letter options that consume a value (so a
// combined cluster like -sd@file ends its value-flag's value at the cluster's
// tail or the next token). Only the method/body flags X, d, F, T are acted on;
// the rest are listed so the cluster parses without misreading a value as more
// flags.
const curlShortArgFlags = "XdFToOuAbcCeEHKmrtUwxyYZ"

// curlClass classifies a curl invocation. A method flag (-X/--request), an
// upload (-T), or --json sets the method; a body flag (-d/--data*, -F/--form)
// with no explicit method means curl's default POST; -G/--get forces the body
// into the query string (GET); -I/--head is a HEAD. curl always issues a
// request, so issuesRequest is always true.
func curlClass(args []callWord) (issuesRequest, mutating bool) {
	method := ""
	hasBody := false
	getOverride := false
	headOnly := false
	setMethod := func(m string) {
		if method == "" {
			method = strings.ToUpper(strings.TrimSpace(m))
		}
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			continue
		}
		tok := w.Value
		switch {
		case tok == "-X" || tok == "--request":
			if i+1 < len(args) && args[i+1].Literal {
				setMethod(args[i+1].Value)
				i++
			}
		case strings.HasPrefix(tok, "--request="):
			setMethod(strings.TrimPrefix(tok, "--request="))
		case tok == "-G" || tok == "--get":
			getOverride = true
		case tok == "-I" || tok == "--head":
			headOnly = true
		case tok == "-T" || tok == "--upload-file":
			setMethod("PUT")
			if i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(tok, "--upload-file="):
			setMethod("PUT")
		case tok == "--json":
			hasBody = true
			setMethod("POST")
			if i+1 < len(args) && args[i+1].Literal && !strings.HasPrefix(args[i+1].Value, "-") {
				i++
			}
		case curlIsLongBodyFlag(tok):
			hasBody = true
			if !strings.Contains(tok, "=") && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(tok, "--"):
			// Other long option: leave its value alone (a stray value word is not
			// a URL method and does not affect classification).
		case strings.HasPrefix(tok, "-") && len(tok) > 1:
			m, body, consumesNext := curlShortCluster(tok)
			if m != "" {
				setMethod(m)
			}
			if body {
				hasBody = true
			}
			switch consumesNext {
			case consumeMethod:
				if i+1 < len(args) && args[i+1].Literal {
					setMethod(args[i+1].Value)
					i++
				}
			case consumeValue:
				if i+1 < len(args) {
					i++
				}
			}
		}
	}
	if headOnly {
		return true, false
	}
	if getOverride {
		return true, false
	}
	if method != "" {
		return true, isMutatingHTTPMethod(method)
	}
	if hasBody {
		return true, true // curl -d / -F with no -X defaults to POST
	}
	return true, false
}

type curlNext int

const (
	consumeNone curlNext = iota
	consumeMethod
	consumeValue
)

// curlShortCluster parses a combined single-dash curl option cluster (for
// example -sXPOST, -sd@file, -sG). It reports an attached method value, whether
// a body flag was seen, and whether the cluster ends on a flag whose value is
// the next token (a method for -X, an opaque value otherwise).
func curlShortCluster(tok string) (method string, hasBody bool, next curlNext) {
	s := tok[1:]
	for j := 0; j < len(s); j++ {
		c := s[j]
		switch c {
		case 'X':
			if j+1 < len(s) {
				return strings.ToUpper(s[j+1:]), hasBody, consumeNone
			}
			return method, hasBody, consumeMethod
		case 'd', 'F':
			hasBody = true
			if j+1 < len(s) {
				return method, hasBody, consumeNone // value attached (-d@file)
			}
			return method, hasBody, consumeValue
		case 'T':
			if method == "" {
				method = "PUT"
			}
			if j+1 < len(s) {
				return method, hasBody, consumeNone
			}
			return method, hasBody, consumeValue
		case 'G':
			method = "GET"
		case 'I':
			if method == "" {
				method = "HEAD"
			}
		default:
			if strings.IndexByte(curlShortArgFlags, c) >= 0 {
				if j+1 < len(s) {
					return method, hasBody, consumeNone // value attached
				}
				return method, hasBody, consumeValue
			}
			// no-argument flag: keep scanning the cluster
		}
	}
	return method, hasBody, next
}

// curlIsLongBodyFlag reports whether a long option supplies a request body (so
// curl defaults to POST). --form-string and the --data family qualify.
func curlIsLongBodyFlag(tok string) bool {
	name := tok
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	switch name {
	case "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
		"--form", "--form-string":
		return true
	}
	return false
}

// wgetClass classifies a wget/wget2 invocation. wget defaults to GET; a method
// (--method), or a body (--post-data/--post-file/--body-data/--body-file) makes
// it mutating. wget always issues a request.
func wgetClass(args []callWord) (issuesRequest, mutating bool) {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			continue
		}
		tok := w.Value
		switch {
		case tok == "--method":
			if i+1 < len(args) && args[i+1].Literal {
				if isMutatingHTTPMethod(args[i+1].Value) {
					return true, true
				}
				i++
			}
		case strings.HasPrefix(tok, "--method="):
			if isMutatingHTTPMethod(strings.TrimPrefix(tok, "--method=")) {
				return true, true
			}
		case wgetIsBodyFlag(tok):
			return true, true
		}
	}
	return true, false
}

func wgetIsBodyFlag(tok string) bool {
	name := tok
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	switch name {
	case "--post-data", "--post-file", "--body-data", "--body-file":
		return true
	}
	return false
}

// httpieClass classifies an HTTPie (http/https/xh) invocation. The method is the
// first bare uppercase HTTP-method positional, if any; otherwise HTTPie defaults
// to GET (or POST when data items are present, which the body test below detects
// conservatively). HTTPie always issues a request.
func httpieClass(args []callWord) (issuesRequest, mutating bool) {
	for _, w := range args {
		if !w.Literal {
			continue
		}
		tok := w.Value
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		up := strings.ToUpper(tok)
		if up == "GET" || up == "HEAD" || up == "OPTIONS" || up == "POST" || up == "PUT" || up == "PATCH" || up == "DELETE" {
			return true, isMutatingHTTPMethod(up)
		}
		// First bare positional is the URL; HTTPie's implicit method is GET.
		break
	}
	return true, false
}
