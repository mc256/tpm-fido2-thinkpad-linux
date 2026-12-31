package main

import "testing"

func TestSwitchState(t *testing.T) {
	for _, tc := range []struct {
		name             string
		initiallyRunning bool
		wantAfterOpen    bool
	}{
		{"automatically stopped", true, true},
		{"manually stopped", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := switchState{autoSwitchOn: true}
			running := tc.initiallyRunning
			check := func(want bool) {
				t.Helper()
				running = s.shouldRun(running)
				if running != want {
					t.Fatalf("state %+v: got running=%v, want %v", s, running, want)
				}
			}
			s.lidClosed = true
			check(false)
			s.yubiKeyPresent = true
			check(false)
			s.yubiKeyPresent = false
			check(false)
			s.lidClosed = false
			check(tc.wantAfterOpen)
			s.yubiKeyPresent = true
			check(false)
			s.lidClosed = true
			check(false)
			s.lidClosed = false
			check(false)
			s.autoSwitchOn = false
			check(tc.wantAfterOpen)
		})
	}
}
