package db

import (
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestCapNoteRunesRuneBoundary(t *testing.T) {
	// A string of multi-byte runes capped to an odd byte count must still cut on a
	// rune boundary, so the result is always valid UTF-8 (PostgreSQL rejects an
	// invalid byte sequence).
	s := strings.Repeat("é", 100) // 2 bytes per rune
	for _, cap := range []int{1, 7, 33, 64, 199, 200, 201} {
		got := capNoteRunes(s, cap)
		if !utf8.ValidString(got) {
			t.Fatalf("cap %d produced invalid UTF-8: %q", cap, got)
		}
		if n := utf8.RuneCountInString(got); n > cap {
			t.Fatalf("cap %d exceeded: got %d runes", cap, n)
		}
	}
}

func TestCapNoteRunesKeepsRecentAndMarks(t *testing.T) {
	s := "oldest-block-" + strings.Repeat("x", 80) + "\nNEWEST-KEPT"
	const cap = 40
	got := capNoteRunes(s, cap)
	if !strings.Contains(got, "NEWEST-KEPT") {
		t.Fatalf("cap should keep the most recent content, got %q", got)
	}
	if !strings.Contains(got, "truncated") {
		t.Fatalf("cap should mark that older content was dropped, got %q", got)
	}
	if utf8.RuneCountInString(got) > cap {
		t.Fatalf("cap exceeded: %q", got)
	}
}

func TestCapNoteRunesNoOpUnderCap(t *testing.T) {
	s := "short note"
	if got := capNoteRunes(s, 1000); got != s {
		t.Fatalf("under-cap note must be unchanged, got %q", got)
	}
	if got := capNoteRunes(s, 0); got != s {
		t.Fatalf("cap<=0 disables the cap, got %q", got)
	}
}

func TestAppendFindingVerificationNoteAtomicAndPreservesStatus(t *testing.T) {
	d, fid := retestDB(t)
	// Seed a status/poe and an existing note that must be preserved.
	if err := d.SetFindingVerification(fid, VerificationUnverified, 2, "prior human note"); err != nil {
		t.Fatal(err)
	}

	// Concurrent appends must not clobber each other: every line survives (atomic
	// read-modify-write under a row lock), and status/poe are untouched.
	const n = 12
	var wg sync.WaitGroup
	for i := range n {
		i := i
		wg.Go(func() {
			line := "authz-diff line " + string(rune('A'+i))
			if err := d.AppendFindingVerificationNote(fid, line, 0); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	status, poe, note, err := d.FindingVerification(fid)
	if err != nil {
		t.Fatal(err)
	}
	if status != VerificationUnverified || poe != 2 {
		t.Fatalf("append must never change status/poe, got %q/%d", status, poe)
	}
	if !strings.Contains(note, "prior human note") {
		t.Fatalf("existing note must be preserved, got %q", note)
	}
	for i := range n {
		if want := "authz-diff line " + string(rune('A'+i)); !strings.Contains(note, want) {
			t.Fatalf("concurrent append lost a line %q (race); note=%q", want, note)
		}
	}
}

func TestAppendFindingVerificationNoteTotalCap(t *testing.T) {
	d, fid := retestDB(t)
	for range 50 {
		if err := d.AppendFindingVerificationNote(fid, strings.Repeat("x", 100), 300); err != nil {
			t.Fatal(err)
		}
	}
	_, _, note, err := d.FindingVerification(fid)
	if err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(note) > 300 {
		t.Fatalf("total cap not enforced: %d runes", utf8.RuneCountInString(note))
	}
	if !utf8.ValidString(note) {
		t.Fatalf("capped note is not valid UTF-8")
	}
}
