package ctap2

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/userpresence"
)

const (
	testRP      = "example.org"
	testChannel = 1
)

// options builds request options, which are pointers so that null is rejected.
func options(values map[string]bool) map[string]*bool {
	result := map[string]*bool{}
	for name, value := range values {
		result[name] = &value
	}
	return result
}

// newAssertionTest returns a handler with two stored credentials and a function
// that counts fingerprint scans. Scans exit with $SCAN_STATUS.
func newAssertionTest(t *testing.T) (h *Handler, credentialID []byte, scans func() int) {
	t.Helper()
	bin := t.TempDir()
	runs := filepath.Join(bin, "runs")
	t.Setenv("RUNS", runs)
	t.Setenv("SCAN_STATUS", "0")
	for name, script := range map[string]string{
		"fprintd-verify": "echo run >> \"$RUNS\"\nexit \"$SCAN_STATUS\"\n",
		"notify-send":    "exit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)

	signer, err := memory.New()
	if err != nil {
		t.Fatal(err)
	}
	storage, err := NewCredentialStorage(filepath.Join(bin, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	rpIDHash := HashRPID(testRP)
	for _, user := range []string{"alice", "bob"} {
		id, _, _, err := signer.RegisterKey(rpIDHash[:])
		if err != nil {
			t.Fatal(err)
		}
		err = storage.Save(&CredentialMetadata{
			RPID: testRP, UserID: []byte(user), UserName: user, UserDisplayName: user, CredentialID: id,
		})
		if err != nil {
			t.Fatal(err)
		}
		credentialID = id
	}

	scans = func() int {
		data, _ := os.ReadFile(runs)
		return strings.Count(string(data), "\n")
	}
	return NewHandler(signer, userpresence.New(""), storage), credentialID, scans
}

// getAssertion sends the request CBOR-encoded, as a browser would.
func getAssertion(t *testing.T, h *Handler, req *GetAssertionRequest) (byte, []byte) {
	t.Helper()
	hash := sha256.Sum256([]byte(t.Name()))
	req.RPID, req.ClientDataHash = testRP, hash[:]
	data, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return h.HandleCommand(t.Context(), testChannel, CmdGetAssertion, data)
}

func decodeAssertion(t *testing.T, status byte, data []byte) GetAssertionResponse {
	t.Helper()
	if status != StatusSuccess {
		t.Fatalf("got status 0x%02x", status)
	}
	var resp GetAssertionResponse
	if err := cbor.Unmarshal(data, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestGetAssertionUserPresence(t *testing.T) {
	const verified = FlagUserPresent | FlagUserVerified
	for _, tc := range []struct {
		name      string
		options   map[string]bool
		wantScans int
		wantFlags byte
	}{
		{"no options", nil, 1, verified},
		{"up true", map[string]bool{"up": true}, 1, verified},
		{"up false", map[string]bool{"up": false}, 0, 0},
		{"up false with uv", map[string]bool{"up": false, "uv": true}, 1, verified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, id, scans := newAssertionTest(t)
			status, data := getAssertion(t, h, &GetAssertionRequest{
				AllowList: []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
				Options:   options(tc.options),
			})
			resp := decodeAssertion(t, status, data)
			if resp.User != nil {
				t.Errorf("allow-list assertion returned user details")
			}
			if got := scans(); got != tc.wantScans {
				t.Errorf("got %d scans, want %d", got, tc.wantScans)
			}
			if got := resp.AuthData[32]; got != tc.wantFlags {
				t.Errorf("got flags 0x%02x, want 0x%02x", got, tc.wantFlags)
			}
		})
	}
}

func TestGetAssertionRejectedScan(t *testing.T) {
	h, id, _ := newAssertionTest(t)
	t.Setenv("SCAN_STATUS", "1")
	status, _ := getAssertion(t, h, &GetAssertionRequest{
		AllowList: []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
		Options:   options(map[string]bool{"up": true}),
	})
	if status != StatusOperationDenied {
		t.Errorf("got status 0x%02x", status)
	}
}

func TestGetAssertionNoHmacSecretWithoutUserPresence(t *testing.T) {
	h, id, scans := newAssertionTest(t)
	status, data := getAssertion(t, h, &GetAssertionRequest{
		AllowList:  []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
		Extensions: map[string]interface{}{"hmac-secret": map[int]int{}},
		Options:    options(map[string]bool{"up": false}),
	})
	if status != StatusUnsupportedOption || data != nil || scans() != 0 {
		t.Errorf("got status 0x%02x, %d bytes, %d scans", status, len(data), scans())
	}
}

func TestSilentPreflightRequiresKnownCredentialIDs(t *testing.T) {
	h, _, scans := newAssertionTest(t)
	for _, uv := range []map[string]bool{{"up": false}, {"up": false, "uv": false}} {
		status, data := getAssertion(t, h, &GetAssertionRequest{Options: options(uv)})
		if status != StatusUnsupportedOption || data != nil || scans() != 0 {
			t.Errorf("got status 0x%02x, %d bytes, %d scans", status, len(data), scans())
		}
		if status, _ := h.HandleCommand(t.Context(), testChannel, CmdGetNextAssertion, nil); status != StatusNotAllowed {
			t.Errorf("unexpected continuation: 0x%02x", status)
		}
	}
}

func TestDiscoverableAssertionWithUV(t *testing.T) {
	h, _, scans := newAssertionTest(t)
	status, data := getAssertion(t, h, &GetAssertionRequest{Options: options(map[string]bool{"up": false, "uv": true})})
	first := decodeAssertion(t, status, data)
	if first.AuthData[32] != FlagUserPresent|FlagUserVerified || first.NumberOfCredentials != 2 {
		t.Fatalf("unexpected verified assertion: flags=%x count=%d", first.AuthData[32], first.NumberOfCredentials)
	}
	getNextVerified(t, h)
	if scans() != 1 {
		t.Errorf("got %d scans, want one", scans())
	}
}

func TestGetAssertionNoHmacSecretWithUpFalseAndUv(t *testing.T) {
	h, id, scans := newAssertionTest(t)
	status, _ := getAssertion(t, h, &GetAssertionRequest{
		AllowList:  []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
		Extensions: map[string]interface{}{"hmac-secret": map[int]int{}},
		Options:    options(map[string]bool{"up": false, "uv": true}),
	})
	if status != StatusUnsupportedOption || scans() != 0 {
		t.Errorf("got status 0x%02x, %d scans", status, scans())
	}
}

func TestGetAssertionNullOption(t *testing.T) {
	h, id, scans := newAssertionTest(t)
	hash := sha256.Sum256([]byte(t.Name()))
	data, err := cbor.Marshal(map[int]any{
		1: testRP,
		2: hash[:],
		3: []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
		5: map[string]any{"up": nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, _ := h.HandleCommand(t.Context(), testChannel, CmdGetAssertion, data)
	if status != StatusCBORUnexpectedType || scans() != 0 {
		t.Errorf("got status 0x%02x, %d scans", status, scans())
	}
}

// getNextVerified expects the second account of a scanned assertion.
func getNextVerified(t *testing.T, h *Handler) {
	t.Helper()
	status, data := h.HandleCommand(t.Context(), testChannel, CmdGetNextAssertion, nil)
	resp := decodeAssertion(t, status, data)
	if resp.AuthData[32] != FlagUserPresent|FlagUserVerified || resp.User == nil || resp.User.Name == "" {
		t.Errorf("got flags 0x%02x, user %+v", resp.AuthData[32], resp.User)
	}
}

func TestNextAssertionIsBoundToItsChannel(t *testing.T) {
	const otherChannel = testChannel + 1
	h, id, _ := newAssertionTest(t)
	status, data := getAssertion(t, h, &GetAssertionRequest{})
	decodeAssertion(t, status, data)

	if status, _ := h.HandleCommand(t.Context(), otherChannel, CmdGetNextAssertion, nil); status != StatusNotAllowed {
		t.Errorf("another channel got status 0x%02x", status)
	}

	// Another channel's request must not replace this channel's state.
	hash := sha256.Sum256([]byte("other"))
	silent, err := cbor.Marshal(&GetAssertionRequest{
		RPID: testRP, ClientDataHash: hash[:], Options: options(map[string]bool{"up": false}),
		AllowList: []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, data = h.HandleCommand(t.Context(), otherChannel, CmdGetAssertion, silent)
	decodeAssertion(t, status, data)

	getNextVerified(t, h)
}

func TestNextAssertionExpires(t *testing.T) {
	h, _, _ := newAssertionTest(t)
	status, data := getAssertion(t, h, &GetAssertionRequest{})
	decodeAssertion(t, status, data)
	h.assertionStates[testChannel].expires = time.Now().Add(-time.Second)

	if status, _ := h.HandleCommand(t.Context(), testChannel, CmdGetNextAssertion, nil); status != StatusNotAllowed {
		t.Errorf("got status 0x%02x", status)
	}
}
