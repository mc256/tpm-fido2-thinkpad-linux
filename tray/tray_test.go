package tray

import (
	"context"
	"testing"
	"time"
)

func TestDispatchBeforeReady(t *testing.T) {
	tr := New(nil, nil, nil, nil)
	tr.SetAutoSwitch(false)
	if tr.initialAutoSwitch {
		t.Fatal("auto-switch setting was lost before menu creation")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	called := false
	go tr.Dispatch(ctx, func() { called = true })
	select {
	case update := <-tr.updates:
		if called {
			t.Fatal("monitor updated the tray before the event loop ran")
		}
		update()
		if !called {
			t.Fatal("startup event was lost")
		}
	case <-ctx.Done():
		t.Fatal("startup event never reached the event loop")
	}
}
