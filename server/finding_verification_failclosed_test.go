package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The final verification gates read the finding's own row to run the FP guard and
// the prompt-injection taint check. If that read fails, verification must fail
// closed to not_assessed — never fall through to verified (M-4). This exercises the
// shared guard directly, so it needs no database and no broken connection pool.
func TestFindingReadFailClosedNeverVerified(t *testing.T) {
	cases := []struct {
		name string
		f    *db.DBFinding
		err  error
	}{
		{"read error", nil, errors.New("connection reset")},
		{"read error with stale row", &db.DBFinding{}, errors.New("timeout")},
		{"row vanished", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note, ok := findingReadFailClosed(tc.f, tc.err, "the false-positive gate")
			if ok {
				t.Fatalf("read failure must not be treated as readable (ok=true)")
			}
			if status != db.VerificationNotAssessed {
				t.Fatalf("status = %q, want %q (fail closed)", status, db.VerificationNotAssessed)
			}
			if status == db.VerificationVerified {
				t.Fatal("a read failure must never yield verified")
			}
			if note == "" {
				t.Fatal("fail-closed verdict must carry a human-readable reason")
			}
		})
	}

	// A readable finding passes the guard through untouched.
	if status, note, ok := findingReadFailClosed(&db.DBFinding{}, nil, "the taint check"); !ok || status != "" || note != "" {
		t.Fatalf("readable finding should pass the guard: ok=%v status=%q note=%q", ok, status, note)
	}
}
