package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// fakeScopeStore is an in-memory findingScopeStore for the fail-closed gate tests.
type fakeScopeStore struct {
	block     []db.AssetInterceptRule
	taskBlock []db.AssetInterceptRule
	taskAllow []db.AssetInterceptRule
	assets    []*db.Asset
	getErr    error
	listErr   error
	splitErr  error
}

func (f *fakeScopeStore) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) {
	return f.block, f.listErr
}

func (f *fakeScopeStore) TaskInterceptRulesSplit(int64) (block, allow []db.AssetInterceptRule, err error) {
	return f.taskBlock, f.taskAllow, f.splitErr
}

func (f *fakeScopeStore) GetByIDs([]int64) ([]*db.Asset, error) {
	return f.assets, f.getErr
}

func TestFindingScopeGate_GetByIDsErrorFailsClosed(t *testing.T) {
	blockRule := db.AssetInterceptRule{ID: 1, Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"}

	// A bound-asset read error with AssetIDs present must reject, not fall through
	// to the (empty) URL-text fallback and allow.
	store := &fakeScopeStore{
		taskBlock: []db.AssetInterceptRule{blockRule},
		getErr:    errors.New("datastore transient failure"),
	}
	input := db.RecordFindingInput{
		AssetIDs: []int64{7},
		Name:     "No URL finding",
		Summary:  "summary without any http url",
		Evidence: "evidence without any http url",
	}
	reason := evalFindingScopeGate(store, 1, input)
	if reason == "" {
		t.Fatal("expected rejection on GetByIDs error with AssetIDs present, got allow")
	}
	if !strings.Contains(reason, "scope gate unavailable") || !strings.Contains(reason, "resolve finding assets") {
		t.Fatalf("expected a clear scope-gate-unavailable reason, got: %q", reason)
	}
}

func TestFindingScopeGate_BlockedAndAllowedAssets(t *testing.T) {
	blockRule := db.AssetInterceptRule{ID: 1, Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"}

	// Blocked bound asset → reject.
	blockedStore := &fakeScopeStore{
		taskBlock: []db.AssetInterceptRule{blockRule},
		assets:    []*db.Asset{{ID: 7, Domain: "blocked.example.com"}},
	}
	if reason := evalFindingScopeGate(blockedStore, 1, db.RecordFindingInput{AssetIDs: []int64{7}}); reason == "" {
		t.Fatal("expected rejection for a blocked bound asset, got allow")
	}

	// In-scope bound asset, same rules → allow.
	allowedStore := &fakeScopeStore{
		taskBlock: []db.AssetInterceptRule{blockRule},
		assets:    []*db.Asset{{ID: 8, Domain: "inscope.example.com"}},
	}
	if reason := evalFindingScopeGate(allowedStore, 1, db.RecordFindingInput{AssetIDs: []int64{8}}); reason != "" {
		t.Fatalf("expected allow for an in-scope bound asset, got rejection: %q", reason)
	}
}

func TestFindingScopeGate_URLTextFallbackOnlyWhenNoAssetIDs(t *testing.T) {
	blockRule := db.AssetInterceptRule{ID: 1, Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"}

	// No AssetIDs: the URL-text fallback still runs and blocks a blocked host.
	store := &fakeScopeStore{block: []db.AssetInterceptRule{blockRule}}
	input := db.RecordFindingInput{
		Name:     "redirect bug",
		Evidence: "found at https://blocked.example.com/x",
	}
	if reason := evalFindingScopeGate(store, 1, input); reason == "" {
		t.Fatal("expected URL-text fallback to block a blocked host when no AssetIDs present")
	}
}
