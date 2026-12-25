package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The group label goes in and out through the profile API. Leaving it out of an
// update keeps it (older clients), an explicit "" ungroups, and the legacy
// single-config save does not drop it from the profile it rewrites.
func TestProfileAccountGroupThroughAPI(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	save := func(fields map[string]any) (int, int64) {
		t.Helper()
		body, _ := json.Marshal(fields)
		rec := httptest.NewRecorder()
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
		var saved struct{ ID int64 }
		_ = json.Unmarshal(rec.Body.Bytes(), &saved)
		return rec.Code, saved.ID
	}
	const name = "account-group-api-test"
	code, id := save(map[string]any{"name": name, "format": "openai", "model": "m", "api_key": "k", "account_group": " Gemini keys "})
	if code != http.StatusOK {
		t.Fatalf("create: HTTP %d", code)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })

	check := func(when, want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.pgListProfiles(rec, httptest.NewRequest(http.MethodGet, "/api/llm/profiles", nil))
		var list struct{ Profiles []LLMProfileDTO }
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		for _, p := range list.Profiles {
			if p.ID == strconv.FormatInt(id, 10) {
				if p.AccountGroup != want {
					t.Fatalf("%s: account_group = %q, want %q", when, p.AccountGroup, want)
				}
				return
			}
		}
		t.Fatalf("%s: profile missing from the list", when)
	}
	check("after create", "Gemini keys")

	update := map[string]any{"id": id, "name": name, "format": "openai", "model": "m2"}
	if code, _ := save(update); code != http.StatusOK {
		t.Fatalf("update without the label: HTTP %d", code)
	}
	check("after an update without the label", "Gemini keys")

	update["account_group"] = strings.Repeat("x", maxAccountGroupLen+1)
	if code, _ := save(update); code != http.StatusBadRequest {
		t.Fatalf("over-long label: HTTP %d, want 400", code)
	}
	check("after a refused label", "Gemini keys")

	update["account_group"] = ""
	if code, _ := save(update); code != http.StatusOK {
		t.Fatalf("ungroup: HTTP %d", code)
	}
	check("after ungrouping", "")
}

func TestLegacyConfigSaveKeepsAccountGroup(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	previous, err := m.pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.Name == "default" {
			t.Skip(`the test database already has a "default" profile`)
		}
	}
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "default", Format: "openai", Model: "m", APIKey: "k", AccountGroup: "OpenAI keys"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if previous != nil {
			_ = m.pg.SetActiveProfile(previous.ID)
		}
		_, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id)
	})
	if err := s.saveLLMConfig(agent.ConfigFrom("openai", "m2", "", "k", "")); err != nil {
		t.Fatal(err)
	}
	got, err := m.pg.ProfileByID(id)
	if err != nil || got == nil {
		t.Fatalf("ProfileByID: %+v %v", got, err)
	}
	if got.Model != "m2" || got.AccountGroup != "OpenAI keys" {
		t.Fatalf("after the legacy save: model %q group %q, want m2 / OpenAI keys", got.Model, got.AccountGroup)
	}
}
