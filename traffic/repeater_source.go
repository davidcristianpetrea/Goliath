package traffic

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
)

// CapturedRequest is a previously-recorded exchange, loaded by id as the
// starting point for a Repeater replay: the request as the proxy stored it
// (method, absolute URL, header lines and body) plus a bounded view of the
// response that was captured at the time, used as the baseline a tampered
// replay is diffed against. It is read-only; nothing here sends anything.
type CapturedRequest struct {
	ID      string
	Method  string
	URL     string
	Headers []ReplayHeader
	Body    []byte
	// BodyTruncated is true when the stored request body was larger than the
	// caller's cap and Body holds only the first maxBody bytes.
	BodyTruncated bool

	// Baseline response as recorded with the original exchange.
	RespStatus int
	RespBody   []byte
	RespLen    int // full stored length (RespBody may be bounded/previewed)
}

// ErrCapturedNotFound is returned when no exchange with the given id has a
// stored request to replay.
var ErrCapturedNotFound = errors.New("captured exchange not found")

// CapturedForReplay loads the recorded exchange id so the Repeater can use it as
// the starting point for a tampered replay. maxBody bounds how much of the
// request and response bodies are read back (0 selects a sane default). The
// returned URL is the absolute URL recorded for the exchange; headers are the
// request header lines in stored order (the request line itself is dropped).
//
// It performs no network I/O and sends nothing: it only reads the traffic store.
func (t *Traffic) CapturedForReplay(id string, maxBody int) (CapturedRequest, error) {
	if maxBody <= 0 {
		maxBody = maxReplayBody
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return CapturedRequest{}, fmt.Errorf("%w: empty id", ErrCapturedNotFound)
	}

	var (
		method, rawURL    string
		status, respLen   int
		reqHead, respHead string
		reqBody, respBody []byte
		reqBlob, respBlob sql.NullString
	)
	err := t.db.QueryRow(`SELECT e.method,e.url,e.status,e.resp_len,
b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?`, id).
		Scan(&method, &rawURL, &status, &respLen, &reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if errors.Is(err, sql.ErrNoRows) {
		return CapturedRequest{}, fmt.Errorf("%w: %s", ErrCapturedNotFound, id)
	}
	if err != nil {
		return CapturedRequest{}, err
	}
	if strings.TrimSpace(method) == "" || strings.TrimSpace(rawURL) == "" {
		return CapturedRequest{}, fmt.Errorf("exchange %s has no HTTP method/URL to replay (non-HTTP evidence cannot be replayed)", id)
	}

	out := CapturedRequest{
		ID:         id,
		Method:     strings.ToUpper(strings.TrimSpace(method)),
		URL:        strings.TrimSpace(rawURL),
		Headers:    parseStoredRequestHeaders(reqHead),
		RespStatus: status,
		RespLen:    respLen,
	}
	out.Body, out.BodyTruncated = t.readStoredBody(reqBody, reqBlob, maxBody)
	out.RespBody, _ = t.readStoredBody(respBody, respBlob, maxBody)
	return out, nil
}

// readStoredBody returns a body bounded to maxBody: the inline bytes, or the
// blob's first maxBody bytes when the body spilled to the blob store. The second
// result reports whether the full body was longer than what is returned.
func (t *Traffic) readStoredBody(inline []byte, blob sql.NullString, maxBody int) ([]byte, bool) {
	if blob.Valid && blob.String != "" {
		f, size, err := t.Blob(blob.String)
		if err == nil {
			defer f.Close()
			data, rerr := io.ReadAll(io.LimitReader(f, int64(maxBody)+1))
			if rerr == nil {
				if len(data) > maxBody {
					return data[:maxBody], true
				}
				return data, size > int64(len(data))
			}
		}
		// Fall back to the inline preview if the blob cannot be read.
	}
	if len(inline) > maxBody {
		return inline[:maxBody], true
	}
	return inline, false
}

// parseStoredRequestHeaders parses the header lines of a stored request head
// ("METHOD path HTTP/x\nName: Value\n…"): the first line is the request line and
// is dropped, the rest become headers in stored order (duplicates preserved).
// The Host line is dropped: Replay sets the Host from the URL and rejects a Host
// header that diverges from it.
func parseStoredRequestHeaders(raw string) []ReplayHeader {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) <= 1 {
		return nil
	}
	var out []ReplayHeader
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || strings.EqualFold(name, "Host") {
			continue
		}
		out = append(out, ReplayHeader{Name: name, Value: strings.TrimSpace(line[colon+1:])})
	}
	return out
}
