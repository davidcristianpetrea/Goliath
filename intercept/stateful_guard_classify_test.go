package intercept

import "testing"

// TestClassifyHTTPAction_MutatingForms covers the shell-command mutation detection
// for curl, wget/wget2 and raw request literals. Over-classifying (a GET treated as
// mutating) is the safe side; under-classifying a real mutation is the bug these
// cases guard against.
func TestClassifyHTTPAction_MutatingForms(t *testing.T) {
	cases := []struct {
		name    string
		cmd     string
		wantMut bool
	}{
		// --- curl (existing behaviour, must stay intact) ---
		{"curl_X_POST", `curl -X POST https://example.com/x -d 'a=1'`, true},
		{"curl_data", `curl --data 'a=1' https://example.com/x`, true},
		{"curl_form", `curl -F file=@a.txt https://example.com/upload`, true},
		{"curl_plain_get", `curl https://example.com/x`, false},
		{"curl_get_explicit", `curl -X GET https://example.com/x`, false},

		// --- wget / wget2 mutation forms (PF-2) ---
		{"wget_method_eq", `wget --method=POST --body-data='a=1' https://example.com/x`, true},
		{"wget_method_space", `wget --method PUT https://example.com/x`, true},
		{"wget_post_data", `wget --post-data='a=1' https://example.com/x`, true},
		{"wget_post_file", `wget --post-file=payload.txt https://example.com/x`, true},
		{"wget_body_data", `wget2 --body-data='a=1' https://example.com/x`, true},
		{"wget_body_file", `wget2 --body-file=payload.bin https://example.com/x`, true},
		{"wget_plain_get", `wget https://example.com/`, false},

		// --- raw HTTP request literal piped to a socket tool (PF-2) ---
		{"raw_post_nc", `printf 'POST /x HTTP/1.1\r\nHost: example.com\r\n\r\na=1' | nc example.com 80`, true},
		{"raw_put_openssl", `printf 'PUT /x HTTP/1.1\r\nHost: example.com\r\n\r\n' | openssl s_client -connect example.com:443`, true},
		{"raw_get_not_mutating", `printf 'GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n' | nc example.com 80`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, mutating, _ := ClassifyHTTPAction("Bash", nil, c.cmd, "")
			if mutating != c.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q) mutating=%v, want %v", c.cmd, mutating, c.wantMut)
			}
		})
	}
}
