package fidohid

import (
	"context"
	"testing"
	"time"
)

type handlerProbe struct {
	command chan context.Context
	reset   chan uint32
}

func (p *handlerProbe) HandleCommand(ctx context.Context, cid uint32, cmd byte, data []byte) (byte, []byte) {
	p.command <- ctx
	<-ctx.Done()
	return 0, nil
}

func (p *handlerProbe) ResetChannel(cid uint32) {
	p.reset <- cid
}

func TestChannelCancellation(t *testing.T) {
	const cid = 37
	for _, op := range []byte{cmdCancel, cmdInit} {
		p := &handlerProbe{command: make(chan context.Context, 1), reset: make(chan uint32, 1)}
		// New only constructs the descriptor. No HID device is opened.
		d, err := New("test", p)
		if err != nil {
			t.Fatal(err)
		}
		d.handleInitPacket(cid, cmdCBOR, 1, []byte{2})
		d.handleInitPacket(cid, op, 0, nil)
		select {
		case got := <-p.reset:
			if got != cid {
				t.Fatalf("reset channel %d, want %d", got, cid)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing reset after command 0x%02x", op)
		}
		select {
		case ctx := <-p.command:
			if ctx.Err() != context.Canceled {
				t.Fatalf("command 0x%02x did not cancel the old request", op)
			}
		case <-time.After(time.Second):
			t.Fatal("missing CBOR command")
		}
	}
}
