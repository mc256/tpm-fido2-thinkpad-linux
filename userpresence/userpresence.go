package userpresence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const touchSensorPrompt = "Touch fingerprint sensor to confirm."

// maxAttempts is how many non-matching scans are allowed before a request
// fails. Failing right away makes browsers resend the request immediately.
const maxAttempts = 3

// UserPresence handles user presence confirmation via fingerprint reader
type UserPresence struct {
	mu            sync.Mutex
	activeRequest *request

	// finger is the fprintd finger name to pass via `fprintd-verify -f`.
	// Empty means let fprintd pick automatically (original behavior).
	finger string

	// promptMu is held by a prompt goroutine until its last notification is
	// out, which can be after activeRequest was cleared. It guards
	// notificationID and keeps one request's notifications from overwriting
	// the next one's.
	promptMu sync.Mutex
	// notificationID identifies the last notification, so that later ones
	// replace it.
	notificationID string
}

type request struct {
	timeout          time.Duration
	pendingResult    chan Result
	extendTimeout    chan time.Duration
	challengeParam   [32]byte
	applicationParam [32]byte
}

// Result represents the outcome of a user presence check
type Result struct {
	OK    bool
	Error error
}

// New creates a new UserPresence handler. finger, if non-empty, is passed to
// `fprintd-verify -f <finger>` to pin verification to a specific enrolled
// finger. If empty, fprintd chooses automatically (original behavior).
func New(finger string) *UserPresence {
	return &UserPresence{finger: finger}
}

// ConfirmPresence requests user presence confirmation via fingerprint
func (up *UserPresence) ConfirmPresence(prompt string, challengeParam, applicationParam [32]byte) (chan Result, error) {
	up.mu.Lock()
	defer up.mu.Unlock()

	timeout := 30 * time.Second

	if up.activeRequest != nil {
		if challengeParam != up.activeRequest.challengeParam || applicationParam != up.activeRequest.applicationParam {
			return nil, errors.New("other request already in progress")
		}

		extendTimeoutChan := up.activeRequest.extendTimeout

		go func() {
			select {
			case extendTimeoutChan <- timeout:
			case <-time.After(2 * time.Second):
			}
		}()

		return up.activeRequest.pendingResult, nil
	}

	up.activeRequest = &request{
		timeout:          timeout,
		challengeParam:   challengeParam,
		applicationParam: applicationParam,
		pendingResult:    make(chan Result),
		extendTimeout:    make(chan time.Duration),
	}

	go up.promptFingerprint(up.activeRequest, prompt)

	return up.activeRequest.pendingResult, nil
}

func (up *UserPresence) promptFingerprint(req *request, prompt string) {
	sendResult := func(r Result) {
		select {
		case req.pendingResult <- r:
		case <-time.After(2 * time.Second):
			// Client likely gone
		}

		up.mu.Lock()
		up.activeRequest = nil
		up.mu.Unlock()
	}

	up.promptMu.Lock()
	defer up.promptMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), req.timeout)
	defer cancel()

	log.Printf("userpresence: prompt=%s", prompt)

	message := prompt + "\n\n" + touchSensorPrompt
	up.notifyPrompt(message)

	failure, err := up.verifyWithRetries(ctx, message)

	// Deliver the result before the final notification: a slow notification
	// daemon must not make the caller time out after a successful scan.
	sendResult(Result{OK: err == nil, Error: err})

	if err != nil {
		up.notify("Fingerprint verification failed: "+failure, "-u", "normal", "-t", "10000")
	} else {
		up.notify("Fingerprint verified.", "-u", "normal", "-t", "2000", "-e")
	}
}

// verifyWithRetries scans until a finger matches, allowing maxAttempts
// non-matching scans. On failure it also returns the reason to show the user.
func (up *UserPresence) verifyWithRetries(ctx context.Context, message string) (string, error) {
	var args []string
	if up.finger != "" {
		args = []string{"-f", up.finger}
	}

	for attempt := 1; ; attempt++ {
		output, err := verifyFingerprint(ctx, args)
		if err == nil {
			log.Printf("userpresence: fingerprint verified successfully")
			return "", nil
		}
		log.Printf("userpresence: fprintd-verify failed: %v", err)

		if ctx.Err() == context.DeadlineExceeded {
			return "timed out waiting for touch.", errors.New("fingerprint verification timed out")
		}

		// Only a non-matching finger is worth another attempt. Other errors,
		// such as a missing enrollment, would just fail again.
		if !strings.Contains(output, "verify-no-match") {
			return lastLine(output, err), err
		}

		if attempt == maxAttempts {
			return fmt.Sprintf("not recognized after %d attempts.", maxAttempts), err
		}

		up.notifyPrompt(fmt.Sprintf("%s\n\nNot recognized, try again (%d/%d).", message, attempt+1, maxAttempts))
	}
}

// verifyFingerprint runs fprintd-verify once and returns its output.
func verifyFingerprint(ctx context.Context, args []string) (string, error) {
	log.Printf("userpresence: launching fprintd-verify %v", args)
	fprintCmd := exec.CommandContext(ctx, "fprintd-verify", args...)
	var output bytes.Buffer
	// Must not use stdout - Native Messaging uses it. Also capture the
	// output (in addition to logging it) so the failure notification can
	// include fprintd-verify's own error message.
	fprintCmd.Stdout = io.MultiWriter(os.Stderr, &output)
	// Give os/exec the same writer so it serializes access to the buffer.
	fprintCmd.Stderr = fprintCmd.Stdout

	err := fprintCmd.Run()
	return output.String(), err
}

// lastLine returns the last non-empty line of fprintd-verify's captured
// output, which usually holds its actual error message (e.g. "Finger
// 'left-thumb' not enrolled for user ."). Falls back to err if output is
// empty.
func lastLine(output string, err error) string {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return err.Error()
	}
	lines := strings.Split(trimmed, "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// notifyPrompt asks for a scan. It is critical so that it stays visible.
func (up *UserPresence) notifyPrompt(body string) {
	up.notify(body, "-u", "critical", "-t", "30000")
}

// notify shows a desktop notification, replacing the previous one if any.
// It waits briefly for notify-send to report the notification's ID.
func (up *UserPresence) notify(body string, options ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	args := append([]string{"-p"}, options...)
	if up.notificationID != "" {
		args = append(args, "-r", up.notificationID)
	}
	args = append(args, "TPM-FIDO", body)

	output, err := exec.CommandContext(ctx, "notify-send", args...).Output()
	if err != nil {
		var stderr []byte
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			stderr = bytes.TrimSpace(exitErr.Stderr)
		}
		log.Printf("userpresence: notify-send failed: %v: %s", err, stderr)
		return
	}
	if id := strings.TrimSpace(string(output)); id != "" {
		up.notificationID = id
	}
}
