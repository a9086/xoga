package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mockInstances(t *testing.T) (instanceResolver, func() string) {
	t.Helper()
	dir := t.TempDir()
	resolve := func(n string) (string, string, string) { return n, n, filepath.Join(dir, n+".conf") }
	script := `#!/bin/sh
echo "$1 $2" >> "$TRACE"
if [ "$1 $2" = "$FAIL" ]; then exit 1; fi
if [ "$1" = show ]; then
 echo "ActiveState=${ACTIVE-active}"
 echo "UnitFileState=${ENABLED-enabled}"
fi
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", filepath.Join(dir, "trace"))
	t.Setenv("FAIL", "")
	t.Setenv("ACTIVE", "active")
	t.Setenv("ENABLED", "enabled")
	_, _, p := resolve("old")
	if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	return resolve, func() string { b, _ := os.ReadFile(os.Getenv("TRACE")); return strings.TrimSpace(string(b)) }
}

func TestReservedInstances(t *testing.T) {
	r, trace := mockInstances(t)
	for _, n := range []string{" default ", "xoga\t", " ", "../bad"} {
		if validCustomName(strings.TrimSpace(n)) || removeInstances([]string{"old", n}, r) == nil || renameInstance("old", n, r) == nil {
			t.Fatal(n)
		}
	}
	if trace() != "" {
		t.Fatal(trace())
	}
}

func TestRemoveFailure(t *testing.T) {
	for _, action := range []string{"stop old", "disable old"} {
		r, trace := mockInstances(t)
		t.Setenv("FAIL", action)
		_, _, p := r("old")
		if removeInstances([]string{"old"}, r) == nil || !fileExists(p) || !strings.HasSuffix(trace(), action) {
			t.Fatal(trace())
		}
	}
}

func TestRenameRollback(t *testing.T) {
	for _, action := range []string{"show old", "stop old", "disable old", "enable new", "start new"} {
		r, trace := mockInstances(t)
		t.Setenv("FAIL", action)
		_, _, old := r("old")
		_, _, next := r("new")
		if renameInstance("old", "new", r) == nil {
			t.Fatal(action)
		}
		b, _ := os.ReadFile(old)
		if string(b) != "original" || fileExists(next) {
			t.Fatal(action, trace())
		}
		if action == "start new" && !strings.HasSuffix(trace(), "disable new\nenable old\nstart old") {
			t.Fatal(trace())
		}
	}
}

func TestRenameState(t *testing.T) {
	for _, active := range []string{"active", "inactive"} {
		for _, enabled := range []string{"enabled", "disabled"} {
			r, trace := mockInstances(t)
			t.Setenv("ACTIVE", active)
			t.Setenv("ENABLED", enabled)
			if err := renameInstance("old", "new", r); err != nil {
				t.Fatal(err)
			}
			want := "show old"
			if active == "active" {
				want += "\nstop old"
			}
			if enabled == "enabled" {
				want += "\ndisable old\nenable new"
			}
			if active == "active" {
				want += "\nstart new"
			}
			if trace() != want {
				t.Fatal(trace(), want)
			}
		}
	}
}
