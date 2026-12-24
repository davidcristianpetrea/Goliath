package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sqlfake"
)

func TestReverifyValidatesBody(t *testing.T) {
	// The fake database has no findings, so a body that passes validation gets a 404.
	pg := &db.DB{DB: sqlfake.Open(sqlfake.DB{})}
	t.Cleanup(func() { _ = pg.Close() })
	s := &Server{m: &Manager{pg: pg}}
	for body, want := range map[string]int{
		``:                    404,
		`{}`:                  404,
		`{"poe_level":0}`:     404,
		`{"poe_level":4}`:     404,
		`{"poe_level":5}`:     400,
		`{"poe_level":-1}`:    400,
		`{"poe_level":"3"}`:   400,
		`{"poe_level":3`:      400,
		`not json`:            400,
		`{"poe_level":3} {}`:  400,
		`{"quotes":"single"}`: 400,
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/reverify", strings.NewReader(body))
		r.SetPathValue("id", "1")
		w := httptest.NewRecorder()
		s.reverifyFinding(w, r)
		if w.Code != want {
			t.Errorf("body %q: status %d, want %d (%s)", body, w.Code, want, w.Body)
		}
	}
}
