package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfinedReadFileSizeCap verifies PF-3: an oversized file is read only up to
// maxReadFileBytes (Read annotates, Edit refuses), while small files and the
// offset/limit window are unaffected.
func TestConfinedReadFileSizeCap(t *testing.T) {
	f := newConfinedFixture(t)

	// An oversized text file: one byte over the cap, filled with short lines.
	big := filepath.Join(f.work, "big.txt")
	line := []byte("0123456789abcdef0123456789abcdef\n") // 33 bytes
	buf := bytes.Repeat(line, (maxReadFileBytes/len(line))+2)
	if int64(len(buf)) <= maxReadFileBytes {
		t.Fatalf("test setup: file not larger than cap (%d <= %d)", len(buf), maxReadFileBytes)
	}
	if err := os.WriteFile(big, buf, 0o644); err != nil {
		t.Fatal(err)
	}

	// Read: bounded + annotated, never the whole file.
	res := f.call(t, "Read", map[string]any{"file_path": "big.txt"})
	out := res.Flatten()
	if res.IsError {
		t.Fatalf("Read of oversized file errored: %s", out)
	}
	if !strings.Contains(out, "read cap") {
		t.Fatalf("expected truncation annotation in Read output, got: %s", out[:min(len(out), 400)])
	}
	if len(out) >= len(buf) {
		t.Fatalf("Read returned the whole oversized file (%d bytes of %d)", len(out), len(buf))
	}

	// Edit: must refuse rather than write back a truncated prefix.
	resE := f.call(t, "Edit", map[string]any{"file_path": "big.txt", "old_string": "0123456789abcdef", "new_string": "x"})
	if !resE.IsError || !strings.Contains(resE.Flatten(), "edit cap") {
		t.Fatalf("expected Edit to refuse an oversized file, got: %s", resE.Flatten())
	}
	// The file on disk must be unchanged by the refused edit.
	if after, err := os.ReadFile(big); err != nil || len(after) != len(buf) {
		t.Fatalf("oversized file was modified by a refused edit: len=%d err=%v", len(after), err)
	}

	// MultiEdit: likewise refuses.
	resM := f.call(t, "MultiEdit", map[string]any{"file_path": "big.txt", "edits": []any{map[string]any{"old_string": "0123456789abcdef", "new_string": "x"}}})
	if !resM.IsError || !strings.Contains(resM.Flatten(), "edit cap") {
		t.Fatalf("expected MultiEdit to refuse an oversized file, got: %s", resM.Flatten())
	}

	// A small file still reads fully, with no truncation note.
	small := "line1\nline2\nline3\n"
	if err := os.WriteFile(filepath.Join(f.work, "small.txt"), []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	resS := f.call(t, "Read", map[string]any{"file_path": "small.txt"})
	outS := resS.Flatten()
	if resS.IsError || strings.Contains(outS, "read cap") {
		t.Fatalf("small file read unexpectedly annotated/failed: %s", outS)
	}
	for _, want := range []string{"line1", "line2", "line3"} {
		if !strings.Contains(outS, want) {
			t.Fatalf("small file not fully read, missing %q: %s", want, outS)
		}
	}

	// The offset/limit window still works on a normal file.
	resW := f.call(t, "Read", map[string]any{"file_path": "small.txt", "offset": 2, "limit": 1})
	outW := resW.Flatten()
	if resW.IsError || !strings.Contains(outW, "line2") || strings.Contains(outW, "line1") || strings.Contains(outW, "line3") {
		t.Fatalf("offset/limit window broken: %s", outW)
	}
}
