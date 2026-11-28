package trafficcontrol

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

type stubOutbound struct {
	adapter.Outbound
}

func (stubOutbound) Tag() string  { return "direct" }
func (stubOutbound) Type() string { return "direct" }

type stubConditionalConn struct {
	net.Conn
	calls atomic.Int32
}

func (c *stubConditionalConn) TryCloseWrite() (bool, error) {
	c.calls.Add(1)
	return true, nil
}

func TestManagerRoutedConnectionPreservesConditionalWriteCloser(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })

	manager := NewManager()
	meta := adapter.InboundContext{
		OutboundChain: []adapter.Outbound{stubOutbound{}},
	}
	input := &stubConditionalConn{Conn: left}
	tracked := manager.RoutedConnection(context.Background(), input, meta, nil, stubOutbound{})

	cond, ok := tracked.(conditionalWriteCloser)
	if !ok {
		t.Fatalf("expected tracked conn to preserve conditionalWriteCloser, got %T", tracked)
	}
	if _, leaked := tracked.(N.WriteCloser); leaked {
		t.Fatalf("tracked conn must not expose N.WriteCloser when input only exposes conditionalWriteCloser")
	}
	if closed, err := cond.TryCloseWrite(); !closed || err != nil || input.calls.Load() != 1 {
		t.Fatalf("TryCloseWrite = (%v, %v), calls=%d", closed, err, input.calls.Load())
	}
	if manager.ConnectionsLen() != 1 {
		t.Fatalf("ConnectionsLen during half-close = %d, want 1", manager.ConnectionsLen())
	}
	if err := tracked.Close(); err != nil {
		t.Fatal(err)
	}
	if manager.ConnectionsLen() != 0 {
		t.Fatalf("ConnectionsLen after Close = %d, want 0", manager.ConnectionsLen())
	}
}
