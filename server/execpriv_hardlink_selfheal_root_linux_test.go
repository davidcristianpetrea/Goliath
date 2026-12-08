//go:build linux

package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// breakSharedHardlinks gives each copy of an in-subtree hard-linked file its own
// inode so the shareRunDirs tripwire does not brick startup after a scan whose
// captured-asset dedup hard-linked an identical file across two task directories.
func TestBreakSharedHardlinksDelinksInTreeAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	nlink := func(p string) uint64 {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Nlink)
	}
	ino := func(p string) uint64 {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Ino)
	}

	data := t.TempDir()
	i1 := filepath.Join(data, "tasks", "t1", "i1", "js")
	i2 := filepath.Join(data, "tasks", "t1", "i2", "js")
	for _, d := range []string{i1, i2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a := filepath.Join(i1, "chunk.js")
	b := filepath.Join(i2, "chunk.js")
	content := []byte("captured asset body")
	if err := os.WriteFile(a, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Fatal(err)
	}
	if nlink(a) != 2 || ino(a) != ino(b) {
		t.Fatalf("setup: expected a and b to share one inode with Nlink 2")
	}

	breakSharedHardlinks(data)

	if n := nlink(a); n != 1 {
		t.Errorf("%s still has Nlink %d after de-link", a, n)
	}
	if n := nlink(b); n != 1 {
		t.Errorf("%s still has Nlink %d after de-link", b, n)
	}
	if ino(a) == ino(b) {
		t.Error("a and b still share an inode after de-link")
	}
	for _, p := range []string{a, b} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(content) {
			t.Errorf("%s content changed: %q", p, got)
		}
	}
	// With no multiply-linked files left, shareRunDirs must now accept the tree.
	if err := shareRunDirs(data, DefaultExecGID); err != nil {
		t.Errorf("shareRunDirs refused the de-linked tree: %v", err)
	}
}

// A hard link whose other end is outside the run-directory subtrees (as a key, the
// config file or the MITM CA is) must be left untouched, so the shareWithExecGroup
// tripwire still refuses it instead of the content being copied into a group-readable
// file.
func TestBreakSharedHardlinksKeepsOutOfTreeLinkAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	nlink := func(p string) uint64 {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Nlink)
	}
	ino := func(p string) uint64 {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Ino)
	}

	data := t.TempDir()
	i1 := filepath.Join(data, "tasks", "t1", "i1")
	if err := os.MkdirAll(i1, 0o755); err != nil {
		t.Fatal(err)
	}
	// The secret lives outside the tasks/ and sessions/ subtrees that
	// breakSharedHardlinks scans, mirroring the real key and config locations.
	secret := filepath.Join(data, "root-secret")
	if err := os.WriteFile(secret, []byte("synthetic secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(i1, "alias")
	if err := os.Link(secret, alias); err != nil {
		t.Fatal(err)
	}

	breakSharedHardlinks(data)

	if n := nlink(alias); n != 2 {
		t.Errorf("out-of-subtree hard link was de-linked (Nlink now %d); a secret could leak", n)
	}
	if ino(alias) != ino(secret) {
		t.Error("alias no longer shares the secret's inode: it was copied")
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != "synthetic secret" {
		t.Errorf("secret content changed: %q (err %v)", got, err)
	}
	// The tripwire must still refuse to share the run directory holding the alias.
	if err := shareWithExecGroup(i1, DefaultExecGID); err == nil {
		t.Error("shareWithExecGroup accepted a run directory with an out-of-subtree hard link")
	}
}
