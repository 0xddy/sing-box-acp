package anytls

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	anytls "github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type sessionRouter struct {
	adapter.Router
	accepted chan net.Conn
}

func (r *sessionRouter) RouteConnectionEx(_ context.Context, c net.Conn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.accepted <- c
}

// Hold a data write while a control frame for the same session queues behind it.
type stalledTransport struct {
	net.Conn
	block           atomic.Bool
	started, resume chan struct{}
	deadlines       atomic.Int32
}

func (c *stalledTransport) Write(p []byte) (int, error) {
	if c.block.CompareAndSwap(true, false) {
		close(c.started)
		<-c.resume
	}
	return c.Conn.Write(p)
}

func (c *stalledTransport) SetWriteDeadline(d time.Time) error {
	if !d.IsZero() {
		c.deadlines.Add(1)
	}
	return c.Conn.SetWriteDeadline(d)
}

func TestControlFrameWaitsForDataWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		log := log.NewNOPFactory().Logger()
		router := &sessionRouter{accepted: make(chan net.Conn, 1)}
		in, err := NewInbound(ctx, router, log, "test", option.AnyTLSInboundOptions{Users: []option.AnyTLSUser{{Name: "user", Password: "test"}}})
		if err != nil {
			t.Fatal(err)
		}
		h := in.(*Inbound)
		defer h.Close()
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		transport := &stalledTransport{Conn: b, started: make(chan struct{}), resume: make(chan struct{})}
		resume := sync.OnceFunc(func() { close(transport.resume) })
		defer resume()
		go h.NewConnection(ctx, transport, adapter.InboundContext{}, nil)
		client, err := anytls.NewClient(anytls.ClientOptions{Password: "test", Logger: log, DialOut: func(context.Context) (net.Conn, error) { return a, nil }})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		peer, err := client.DialContext(ctx, M.ParseSocksaddr("example.com:443"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = peer.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		stream := <-router.accepted
		synctest.Wait()
		count := transport.deadlines.Load()
		transport.block.Store(true)
		wrote, ack := make(chan error, 1), make(chan error, 1)
		go func() { _, err := stream.Write([]byte("reply")); wrote <- err }()
		<-transport.started
		go func() { ack <- stream.(interface{ HandshakeSuccess() error }).HandshakeSuccess() }()
		synctest.Wait()
		if transport.deadlines.Load() != count {
			t.Fatal("control frame changed deadline during the data write")
		}
		resume()
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
		if err := <-ack; err != nil {
			t.Fatal(err)
		}
		if transport.deadlines.Load() <= count {
			t.Fatal("control frame had no deadline")
		}
		var got [5]byte
		if _, err := io.ReadFull(peer, got[:]); err != nil || string(got[:]) != "reply" {
			t.Fatalf("reply %q: %v", got, err)
		}
	})
}
