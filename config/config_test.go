package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "tpm-fido", "config")
	if got := Load(home); got != (Config{}) {
		t.Fatalf("missing config: got %+v, want defaults", got)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, contents, finger string }{
		{"quoted with comments", "# preferred finger\n FPRINTD_FINGER = \"left-thumb\" # note\n", "left-thumb"},
		{"unrelated lines", "malformed\nOTHER=value\nFPRINTD_FINGER=right-index-finger\n", "right-index-finger"},
		{"unknown finger", "FPRINTD_FINGER=right-toe", ""},
		{"invalid override", "FPRINTD_FINGER=left-thumb\nFPRINTD_FINGER=invalid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
				t.Fatal(err)
			}
			if got := Load(home).Finger; got != tc.finger {
				t.Errorf("got finger %q, want %q", got, tc.finger)
			}
		})
	}
}
