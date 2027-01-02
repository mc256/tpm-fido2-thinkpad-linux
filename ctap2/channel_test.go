package ctap2

import (
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestConcurrentPreflights(t *testing.T) {
	h, id, scans := newAssertionTest(t)
	req, err := cbor.Marshal(GetAssertionRequest{
		RPID: testRP, ClientDataHash: make([]byte, 32),
		AllowList: []PublicKeyCredentialDescriptor{{Type: CredentialTypePublicKey, ID: id}},
		Options:   options(map[string]bool{"up": false}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for cid := uint32(1); cid <= 8; cid++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := h.HandleCommand(t.Context(), cid, CmdGetAssertion, req)
			if status != StatusSuccess {
				t.Errorf("channel %d returned 0x%02x", cid, status)
			}
		}()
	}
	wg.Wait()
	if scans() != 0 {
		t.Fatal("unexpected scan")
	}
}

func TestInterveningCommandDiscardsAssertion(t *testing.T) {
	for _, cmd := range []byte{CmdGetInfo, CmdGetAssertion} {
		h, _, _ := newAssertionTest(t)
		status, data := getAssertion(t, h, &GetAssertionRequest{})
		decodeAssertion(t, status, data)
		// The empty payload is malformed for GetAssertion.
		h.HandleCommand(t.Context(), testChannel, cmd, nil)
		if status, _ := h.HandleCommand(t.Context(), testChannel, CmdGetNextAssertion, nil); status != StatusNotAllowed {
			t.Errorf("after command 0x%02x got 0x%02x", cmd, status)
		}
	}
}

func TestFailedAssertionHasNoContinuation(t *testing.T) {
	h, _, _ := newAssertionTest(t)
	status, _ := getAssertion(t, h, &GetAssertionRequest{
		Extensions: map[string]any{"hmac-secret": map[int]int{}},
	})
	if status != StatusExtensionFirst {
		t.Fatalf("expected extension failure, got 0x%02x", status)
	}
	if status, _ := h.HandleCommand(t.Context(), testChannel, CmdGetNextAssertion, nil); status != StatusNotAllowed {
		t.Errorf("got continuation after failure: 0x%02x", status)
	}
}

func TestNonBooleanPreflightOption(t *testing.T) {
	h, _, scans := newAssertionTest(t)
	req, err := cbor.Marshal(map[int]any{
		1: testRP, 2: make([]byte, 32), 5: map[string]any{"up": 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, data := h.HandleCommand(t.Context(), testChannel, CmdGetAssertion, req)
	if status != StatusCBORUnexpectedType || data != nil || scans() != 0 {
		t.Errorf("got status 0x%02x, %d bytes, %d scans", status, len(data), scans())
	}
}
