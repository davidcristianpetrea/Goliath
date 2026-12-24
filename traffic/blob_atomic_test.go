package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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

// A blob restored from an archive goes through the same atomic write (owner-only, no
// temporary file left).
func TestImportArchiveWritesBlobAtomically(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	body := []byte("archived body")
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(ArchiveSnapshot{Version: archiveVersionV2, Blobs: []string{hash}})
	for name, data := range map[string][]byte{"traffic.json": snapshot, "blobs/" + hash + ".bin": body} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.ImportArchive(dir); err != nil {
		t.Fatal(err)
	}
	bucket := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2])
	entries, err := os.ReadDir(bucket)
	if err != nil || len(entries) != 1 {
		t.Fatalf("bucket holds %v (%v), want only the blob", entries, err)
	}
	info, err := os.Stat(filepath.Join(bucket, hash+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("blob mode %o, want 0600", info.Mode().Perm())
	}
}
