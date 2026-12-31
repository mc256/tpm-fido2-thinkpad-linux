package ctap2

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/psanford/tpm-fido/memory"
	"github.com/psanford/tpm-fido/userpresence"
)

// CTAP uses integer CBOR keys while WebAuthn uses string keys. In both
// cases attStmt must be an empty map, not an omitted field or CBOR null.
func TestNoneAttestation(t *testing.T) {
	bin := t.TempDir()
	for _, cmd := range []string{"notify-send", "fprintd-verify"} {
		if err := os.Symlink("/bin/true", filepath.Join(bin, cmd)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	signer, err := memory.New()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(signer, userpresence.New(""), nil)
	const rp = "example.org"
	hash := make([]byte, 32)
	check := func(t *testing.T, format string, statement map[string]any, data []byte) {
		t.Helper()
		if format != "none" || statement == nil || len(statement) != 0 {
			t.Errorf("expected none attestation with an empty map, got %q %#v", format, statement)
		}
		rpHash := HashRPID(rp)
		if len(data) <= 37 || !bytes.HasPrefix(data, rpHash[:]) || data[32]&FlagAttestedCredData == 0 {
			t.Error("missing or invalid attested credential data")
		}
	}

	t.Run("CTAP", func(t *testing.T) {
		status, encoded := h.MakeCredential(t.Context(), &MakeCredentialRequest{
			ClientDataHash: hash,
			RP:             PublicKeyCredentialRpEntity{ID: rp},
			PubKeyCredParams: []PublicKeyCredentialParameters{
				{Type: CredentialTypePublicKey, Alg: COSEAlgES256},
			},
		})
		if status != StatusSuccess {
			t.Fatalf("MakeCredential returned status 0x%02x", status)
		}
		var response MakeCredentialResponse
		if err := cbor.Unmarshal(encoded, &response); err != nil {
			t.Fatal(err)
		}
		check(t, response.Fmt, response.AttStmt, response.AuthData)
	})

	t.Run("WebAuthn", func(t *testing.T) {
		result, err := h.MakeCredentialDirect(t.Context(), &MakeCredentialParams{RPID: rp, ClientDataHash: hash})
		if err != nil {
			t.Fatal(err)
		}
		var obj struct {
			Fmt      string         `cbor:"fmt"`
			AuthData []byte         `cbor:"authData"`
			AttStmt  map[string]any `cbor:"attStmt"`
		}
		if err := cbor.Unmarshal(result.AttestationObject, &obj); err != nil {
			t.Fatal(err)
		}
		check(t, obj.Fmt, obj.AttStmt, obj.AuthData)
		if !bytes.Equal(obj.AuthData, result.AuthData) {
			t.Error("attestation object and result disagree on authenticator data")
		}
	})
}
