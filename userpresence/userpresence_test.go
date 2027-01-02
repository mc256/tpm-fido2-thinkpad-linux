package userpresence

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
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
			up := New(tc.finger)
			ch, err := up.ConfirmPresence("test", [32]byte{}, [32]byte{})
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
			// Keep the mock PATH until the final notification has finished.
			up.promptMu.Lock()
			up.promptMu.Unlock()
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

// mockCommands replaces fprintd-verify and notify-send with shell scripts and
// returns the files in which they record their calls.
func mockCommands(t *testing.T, verify, notify string) (runs, notes string) {
	t.Helper()
	bin := t.TempDir()
	runs = filepath.Join(bin, "runs")
	notes = filepath.Join(bin, "notes")
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("RUNS", runs)
	t.Setenv("NOTES", notes)
	for name, script := range map[string]string{"fprintd-verify": verify, "notify-send": notify} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return runs, notes
}

const (
	// Succeeds from run number $MATCH_ON onwards.
	mockVerify = `echo run >> "$RUNS"
if [ "$(wc -l < "$RUNS")" -ge "$MATCH_ON" ]; then exit 0; fi
echo "Verify result: $FAILURE (done)"
exit 1
`
	// Logs one line per call and reports the notification ID.
	mockNotify = `echo "$*" | tr '\n' ' ' >> "$NOTES"
echo >> "$NOTES"
echo 42
`
)

func confirm(t *testing.T, up *UserPresence) Result {
	t.Helper()
	ch, err := up.ConfirmPresence("test", [32]byte{}, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("fingerprint mock timed out")
		return Result{}
	}
}

// waitForPrompt waits until the last notification is out, then returns all of
// them.
func waitForPrompt(t *testing.T, up *UserPresence, notes string) []string {
	t.Helper()
	up.promptMu.Lock()
	defer up.promptMu.Unlock()
	sent, err := os.ReadFile(notes)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(sent)), "\n")
}

func TestConfirmPresenceRetries(t *testing.T) {
	for _, tc := range []struct {
		name, matchOn, failure, last string
		wantOK                       bool
		wantRuns                     int
	}{
		{"second attempt", "2", "verify-no-match", "Fingerprint verified.", true, 2},
		{"never matches", "9", "verify-no-match", "not recognized after 3 attempts.", false, 3},
		{"other error", "9", "verify-unknown-error", "verify-unknown-error", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs, notes := mockCommands(t, mockVerify, mockNotify)
			t.Setenv("MATCH_ON", tc.matchOn)
			t.Setenv("FAILURE", tc.failure)
			up := New("")

			if result := confirm(t, up); result.OK != tc.wantOK {
				t.Errorf("got %+v, want OK=%v", result, tc.wantOK)
			}
			lines := waitForPrompt(t, up, notes)

			ran, err := os.ReadFile(runs)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(string(ran), "\n"); got != tc.wantRuns {
				t.Errorf("got %d attempts, want %d", got, tc.wantRuns)
			}
			for i, line := range lines {
				if got := strings.Contains(line, "-r 42"); got != (i > 0) {
					t.Errorf("notification %d replaces previous = %v: %s", i, got, line)
				}
			}
			if tc.wantRuns > 1 && !strings.Contains(lines[1], "try again (2/3)") {
				t.Errorf("got second notification %q", lines[1])
			}
			last := lines[len(lines)-1]
			if !strings.Contains(last, tc.last) || !strings.Contains(last, "-u normal") {
				t.Errorf("got last notification %q, want normal urgency and %q", last, tc.last)
			}
		})
	}
}

func TestResentRequestReplacesNotification(t *testing.T) {
	_, notes := mockCommands(t, mockVerify, mockNotify)
	t.Setenv("MATCH_ON", "9")
	t.Setenv("FAILURE", "verify-no-match")
	up := New("")

	// Resubmit as soon as we get the result, without awaiting the last notification.
	confirm(t, up)
	confirm(t, up)
	lines := waitForPrompt(t, up, notes)
	const perRequest = maxAttempts + 1
	if len(lines) != 2*perRequest {
		t.Fatalf("expected two full sets of notifications, got %q", lines)
	}

	if got := lines[perRequest]; !strings.Contains(got, "-r 42") {
		t.Errorf("resent request added a notification: %q", got)
	}
}

func TestRetryPromptHonorsVerificationDeadline(t *testing.T) {
	runs, _ := mockCommands(t, mockVerify, "exec sleep 3\n")
	t.Setenv("MATCH_ON", "2")
	t.Setenv("FAILURE", "verify-no-match")
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()

	start := time.Now()
	reason, err := New("").verifyWithRetries(ctx, "test")
	if err == nil || reason != "timed out waiting for touch." {
		t.Fatalf("got %q, %v, want a timeout", reason, err)
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Errorf("retry notification outlasted the request deadline: %v", elapsed)
	}
	if got, err := os.ReadFile(runs); err != nil || string(got) != "run\n" {
		t.Errorf("expected just one attempt, got %q, %v", got, err)
	}
}

func TestResultDoesNotWaitForFinalNotification(t *testing.T) {
	_, notes := mockCommands(t, "exit 0\n", `case "$*" in *verified*) sleep 1 ;; esac
`+mockNotify)
	up := New("")

	if result := confirm(t, up); !result.OK {
		t.Fatalf("got %+v", result)
	}
	if sent, _ := os.ReadFile(notes); strings.Contains(string(sent), "verified") {
		t.Error("result was delivered after the final notification")
	}
	waitForPrompt(t, up, notes)
}

func TestNotifyFailureDoesNotBlockVerification(t *testing.T) {
	mockCommands(t, "exit 0\n", "echo 'no session bus' >&2\nexit 1\n")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	up := New("")

	if result := confirm(t, up); !result.OK {
		t.Errorf("got %+v", result)
	}
	up.promptMu.Lock() // Wait for the goroutine to stop logging.
	defer up.promptMu.Unlock()
	if !strings.Contains(logs.String(), "no session bus") {
		t.Errorf("notify-send's error is missing from the log:\n%s", logs.String())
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
