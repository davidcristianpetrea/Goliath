package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// A spilled body is complete under its hash or absent: at no moment does the blob path
// show a partial file, and no temporary file is left behind.
func TestSpillIsAtomic(t *testing.T) {
	tr := &Traffic{dir: t.TempDir()}
	body := bytes.Repeat([]byte{0, 1, 2, 3}, 16<<20)
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	bucket := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2])
	path := filepath.Join(bucket, hash+".bin")

	done := make(chan storedBody, 1)
	go func() { done <- tr.spill(body, "application/octet-stream") }()
	for finished := false; !finished; {
		select {
		case got := <-done:
			if got.hash != hash {
				t.Errorf("spill returned hash %q, want %q", got.hash, hash)
			}
			finished = true
		default:
		}
		if info, err := os.Stat(path); err == nil && info.Size() != int64(len(body)) {
			t.Fatalf("partial blob visible: %d of %d bytes", info.Size(), len(body))
		}
	}
	entries, err := os.ReadDir(bucket)
	if err != nil || len(entries) != 1 || entries[0].Name() != hash+".bin" {
		t.Fatalf("bucket holds %v (%v), want only the blob", entries, err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, body) {
		t.Fatalf("blob content differs (%d bytes, %v)", len(data), err)
	}
}
