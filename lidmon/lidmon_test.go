package lidmon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestClosed(t *testing.T) {
	dir := t.TempDir()
	m := &Monitor{glob: filepath.Join(dir, "*", "state")}

	if _, ok := m.closed(); ok {
		t.Fatal("expected ok=false with no lid")
	}

	os.MkdirAll(filepath.Join(dir, "LID"), 0o755)
	state := filepath.Join(dir, "LID", "state")
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{"state:      open\n", false},
		{"state:      closed\n", true},
	} {
		os.WriteFile(state, []byte(tc.content), 0o644)
		got, ok := m.closed()
		if !ok || got != tc.want {
			t.Errorf("%q: got closed=%v ok=%v, want %v", tc.content, got, ok, tc.want)
		}
	}
}

func TestRunClosedAtStartup(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.WriteFile(state, []byte("state: closed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var changes []bool
	m := Monitor{
		glob:     state,
		Interval: time.Millisecond,
		OnChange: func(closed bool) {
			changes = append(changes, closed)
			if len(changes) == 1 {
				if err := os.WriteFile(state, []byte("state: open\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
		},
	}
	m.Run(ctx)
	if !slices.Equal(changes, []bool{true, false}) {
		t.Fatalf("got lid changes %v, want [true false]", changes)
	}
}
