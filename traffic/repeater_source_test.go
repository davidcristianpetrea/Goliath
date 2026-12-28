package traffic

import (
	"strings"
	"testing"
)

func TestCapturedForReplayLoadsStoredRequest(t *testing.T) {
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "POST",
		URL:             "https://api.example.com/v1/login?next=/home",
		Status:          200,
		RequestHeaders:  map[string]string{"content-type": "application/json", "authorization": "Bearer xyz"},
		RequestBody:     `{"user":"u1"}`,
		ResponseHeaders: map[string]string{"content-type": "application/json"},
		ResponseBody:    `{"ok":true}`,
	}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := tr.Page(PageQuery{Query: "login", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("page: %v rows=%d", err, len(rows))
	}
	got, err := tr.CapturedForReplay(rows[0].ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.URL != "https://api.example.com/v1/login?next=/home" {
		t.Fatalf("method/url wrong: %q %q", got.Method, got.URL)
	}
	if string(got.Body) != `{"user":"u1"}` {
		t.Fatalf("req body wrong: %q", got.Body)
	}
	if got.RespStatus != 200 || !strings.Contains(string(got.RespBody), `"ok":true`) {
		t.Fatalf("baseline response wrong: %d %q", got.RespStatus, got.RespBody)
	}
	// Host and the request line must not appear as headers.
	for _, h := range got.Headers {
		if strings.EqualFold(h.Name, "Host") {
			t.Fatalf("Host leaked into replay headers: %+v", got.Headers)
		}
	}
	if _, err := tr.CapturedForReplay("no-such-id", 0); err == nil {
		t.Fatal("missing id must error")
	}
}

func TestParseStoredRequestHeadersDropsRequestLineAndHost(t *testing.T) {
	head := "GET /api/x HTTP/1.1\nHost: t1.example\nAccept: */*\nX-Dup: a\nX-Dup: b\n"
	hs := parseStoredRequestHeaders(head)
	if len(hs) != 3 {
		t.Fatalf("want 3 headers (request line + Host dropped), got %+v", hs)
	}
	if hs[0].Name != "Accept" || hs[1].Name != "X-Dup" || hs[2].Value != "b" {
		t.Fatalf("header order/duplicates not preserved: %+v", hs)
	}
}

func TestParseStoredRequestHeadersCRLF(t *testing.T) {
	head := "POST /x HTTP/1.1\r\nContent-Type: application/json\r\n"
	hs := parseStoredRequestHeaders(head)
	if len(hs) != 1 || hs[0].Name != "Content-Type" || hs[0].Value != "application/json" {
		t.Fatalf("CRLF head not parsed: %+v", hs)
	}
}
