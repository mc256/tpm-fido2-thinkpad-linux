package userpresence

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfirmPresence(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("ARGS", filepath.Join(bin, "args"))
	// Write to both streams to exercise the shared output capture under -race.
	const verify = `#!/bin/sh
printf '%s' "$*" > "$ARGS"
echo 'Verifying'
echo 'Result' >&2
exit "$STATUS"
`
	if err := os.WriteFile(filepath.Join(bin, "fprintd-verify"), []byte(verify), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/bin/true", filepath.Join(bin, "notify-send")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, finger, wantArgs, status string }{
		{"automatic", "", "", "0"},
		{"pinned", "left-thumb", "-f left-thumb", "0"},
		{"rejected", "right-ring-finger", "-f right-ring-finger", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STATUS", tc.status)
			ch, err := New(tc.finger).ConfirmPresence("test", [32]byte{}, [32]byte{})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case result := <-ch:
				wantOK := tc.status == "0"
				if result.OK != wantOK || (result.Error == nil) != wantOK {
					t.Errorf("got %+v for exit status %s", result, tc.status)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fingerprint mock timed out")
			}
			args, err := os.ReadFile(os.Getenv("ARGS"))
			if err != nil {
				t.Fatal(err)
			}
			if string(args) != tc.wantArgs {
				t.Errorf("got arguments %q, want %q", args, tc.wantArgs)
			}
		})
	}
}

func TestLastLine(t *testing.T) {
	err := errors.New("exit status 1")
	if got := lastLine("Verifying\n Finger not enrolled \n\n", err); got != "Finger not enrolled" {
		t.Errorf("got failure message %q", got)
	}
	if got := lastLine(" \n", err); got != err.Error() {
		t.Errorf("got fallback message %q", got)
	}
}
