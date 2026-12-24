package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// FindingVerification reads the machine-checked verification state of a finding:
// its verification_status, poe_level and verification_note. Used by the
// authorization-diff primitive (I-18) to append corroboration while preserving
// the existing status (it never upgrades a finding to verified on its own).
func (d *DB) FindingVerification(findingID int64) (status string, poe int, note string, err error) {
	err = d.QueryRow(
		`SELECT COALESCE(verification_status,'unverified'), COALESCE(poe_level,0), COALESCE(verification_note,'') FROM findings WHERE id=$1`,
		findingID).Scan(&status, &poe, &note)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, "", ErrFindingNotFound
	}
	return status, poe, note, err
}

// AppendFindingVerificationNote atomically appends one line to a finding's
// verification_note WITHOUT touching verification_status or poe_level, enforcing
// a total rune cap on the column. It is used by the authorization-diff primitive
// (I-18) so concurrent corroboration runs cannot clobber each other (a read in
// one goroutine then a write in another would lose the first append) and so the
// column cannot grow without bound across repeated runs. The append and the cap
// happen inside one transaction with a row lock, so it is a single atomic update.
//
// When the capped note would exceed totalCap runes, the OLDEST content is dropped
// (the most recent corroboration is kept) and a truncation marker is prefixed.
// totalCap <= 0 disables the cap.
func (d *DB) AppendFindingVerificationNote(findingID int64, line string, totalCap int) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var note string
	err = tx.QueryRow(
		`SELECT COALESCE(verification_note,'') FROM findings WHERE id=$1 FOR UPDATE`,
		findingID).Scan(&note)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}

	if note != "" {
		note += "\n"
	}
	note += line
	note = capNoteRunes(note, totalCap)

	res, err := tx.Exec(`UPDATE findings SET verification_note=$2 WHERE id=$1`, findingID, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return tx.Commit()
}

// capNoteRunes bounds s to at most cap runes, keeping the TRAILING (most recent)
// content and cutting on a rune boundary so a multi-byte UTF-8 character is never
// split (PostgreSQL rejects an invalid byte sequence). A truncation marker is
// prefixed when content was dropped. cap <= 0 returns s unchanged.
func capNoteRunes(s string, cap int) string {
	if cap <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= cap {
		return s
	}
	const marker = "…[older notes truncated]\n"
	mr := []rune(marker)
	if cap <= len(mr) {
		// Degenerate cap smaller than the marker: just keep the trailing runes.
		return string(r[len(r)-cap:])
	}
	keep := cap - len(mr)
	return marker + string(r[len(r)-keep:])
}

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// CountVerifiedFindings returns how many findings on the given task have
// verification_status = "verified". taskID <= 0 returns 0 (no task context).
// Used by the opt-in goal_met verified-finding gate (IMPROVEMENTS.md I-10).
func (s *ExplorationStore) CountVerifiedFindings(taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, nil
	}
	var n int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM findings WHERE task_id=$1 AND verification_status=$2`,
		taskID, VerificationVerified).Scan(&n)
	return n, err
}

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}
