package drift

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeResolvedFixture(t *testing.T, dir string, caps []string) {
	t.Helper()
	doc := map[string]any{
		"drift":                 "0.3",
		"id":                    "item-get",
		"digest":                "dr2b:sha256:" + strings.Repeat("0", 63) + "1",
		"ref":                   "dr2b:000000000001",
		"required_capabilities": caps,
		"cases": map[string]any{
			"found": map[string]any{
				"at":   []string{"http"},
				"when": map[string]any{"request": "GET /items/1"},
				"then": map[string]any{
					"status": map[string]any{"eq": 200},
					"name":   map[string]any{"eq": "lamp"},
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "item-get.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunDriftCaseVerifiedAndAntiCheatGuards(t *testing.T) {
	tmp := t.TempDir()
	resDir := filepath.Join(tmp, "resolved")
	evFile := filepath.Join(tmp, "events", "go.jsonl")
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeResolvedFixture(t, resDir, []string{"eq"})

	// 1. Positive verified case emits proof event + .meta.json sidecar + observation
	err := RunDriftCase(Spec{
		Contract:     "item-get",
		Test:         "ItemSuite#found",
		Cases:        []string{"found"},
		Level:        "http",
		ResolvedDir:  resDir,
		EventsTarget: evFile,
	}, func(d *CaseHandle) error {
		req, err := d.When("found", "request")
		if err != nil || req != "GET /items/1" {
			t.Fatalf("unexpected when: %v (%v)", req, err)
		}
		return d.Check("found", map[string]any{"status": 200, "name": "lamp"})
	})
	if err != nil {
		t.Fatalf("expected verified pass, got: %v", err)
	}

	metaRaw, err := os.ReadFile(filepath.Join(tmp, "events", "go.meta.json"))
	if err != nil || !strings.Contains(string(metaRaw), "ItemSuite#found") {
		t.Fatalf("missing or incomplete .meta.json sidecar: %v %s", err, string(metaRaw))
	}

	// 2. Missing `then.name` key fails closed
	errMissing := RunDriftCase(Spec{
		Contract:     "item-get",
		Test:         "ItemSuite#incomplete",
		Cases:        []string{"found"},
		Level:        "http",
		ResolvedDir:  resDir,
		EventsTarget: evFile,
	}, func(d *CaseHandle) error {
		return d.Check("found", map[string]any{"status": 200})
	})
	if errMissing == nil || !strings.Contains(errMissing.Error(), "no check for then.name") {
		t.Fatalf("expected missing then.name error, got: %v", errMissing)
	}

	// 3. Self-stubbed BuildOutput never credits `read`
	errStub := RunDriftCase(Spec{
		Contract:     "item-get",
		Test:         "ItemSuite#selfStub",
		Cases:        []string{"found"},
		Level:        "http",
		ResolvedDir:  resDir,
		EventsTarget: evFile,
	}, func(d *CaseHandle) error {
		stub, err := d.BuildOutput("found")
		if err != nil {
			return err
		}
		if err := d.Check("found", stub); err != nil {
			return err
		}
		if len(d.FullyReadCases()) != 0 {
			t.Fatalf("self-stubbed check must not credit FullyReadCases")
		}
		return nil
	})
	if errStub != nil {
		t.Fatalf("unexpected error in build-only test: %v", errStub)
	}

	// 4. Unsupported required capability fails closed
	writeResolvedFixture(t, resDir, []string{"unsupported_future_cap"})
	errCap := RunDriftCase(Spec{
		Contract:     "item-get",
		Test:         "ItemSuite#cap",
		Cases:        []string{"found"},
		Level:        "http",
		ResolvedDir:  resDir,
		EventsTarget: evFile,
	}, func(d *CaseHandle) error { return nil })
	if errCap == nil || !strings.Contains(errCap.Error(), "unsupported required capability") {
		t.Fatalf("expected capability error, got: %v", errCap)
	}
}
