package validate

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowserDriverHelperProcess(t *testing.T) {
	if os.Getenv("RELMAN_WANT_BROWSER_HELPER") != "1" {
		return
	}
	stage := os.Getenv("RELMAN_STAGE")
	if stage == "drive" {
		if dir := os.Getenv("RELMAN_EVIDENCE_DIR"); dir != "" {
			_ = os.WriteFile(filepath.Join(dir, "proof-screenshot.png"), []byte("png-stub"), 0o600)
		}
	}
	fmt.Printf("stage=%s url=%s\n", stage, os.Getenv("RELMAN_TARGET_URL"))
	os.Exit(0)
}

func TestParseBrowserCommandAndSubprocessLifecycle(t *testing.T) {
	args, err := ParseBrowserCommand(`node "scripts/control app.mjs" --headless`)
	if err != nil {
		t.Fatalf("ParseBrowserCommand error: %v", err)
	}
	if len(args) != 3 || args[1] != "scripts/control app.mjs" || args[2] != "--headless" {
		t.Fatalf("unexpected parsed argv: %+v", args)
	}
	if _, err := ParseBrowserCommand(`node "unterminated`); err == nil {
		t.Fatal("expected error for unterminated quote")
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	drv, err := NewSubprocessAppDriver([]string{selfExe, "-test.run=TestBrowserDriverHelperProcess"}, "")
	if err != nil {
		t.Fatalf("NewSubprocessAppDriver: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	evDir := t.TempDir()
	res, err := RunFeatureLifecycle(context.Background(), drv, AppTarget{
		Name:        "ui-target",
		BaseURL:     srv.URL,
		EvidenceDir: evDir,
		Env:         map[string]string{"RELMAN_WANT_BROWSER_HELPER": "1"},
	}, []FeatureRecipe{
		{ID: "login-flow", Title: "Login Flow", Routes: []string{"/login"}},
	})
	if err != nil {
		t.Fatalf("RunFeatureLifecycle(SubprocessAppDriver) error: %v", err)
	}
	if !res.Doctor.Healthy || len(res.Drives) != 1 || !res.Drives[0].Passed || !res.CleanedUp {
		t.Fatalf("unexpected lifecycle result: %+v", res)
	}
	if len(res.Evidence) != 1 || len(res.Evidence[0].Paths) != 1 || !strings.HasSuffix(res.Evidence[0].Paths[0], "proof-screenshot.png") {
		t.Fatalf("expected captured browser artifact in EvidenceBundle, got %+v", res.Evidence)
	}
}
