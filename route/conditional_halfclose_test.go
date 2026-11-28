package route

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestConditionalWriteCloseConnPreservesHalfCloseAcrossDeadlineAndCache(t *testing.T) {
	client, inbound := routeTestTCPPair(t)
	outbound, server := routeTestTCPPair(t)

	// Simulate sniff consuming a prefix before wrapping in deadline + CachedConn.
	prefix := []byte("hello-sniffed-prefix")
	if _, err := client.Write(prefix); err != nil {
		t.Fatal(err)
	}
	cachedBuf := buf.NewSize(len(prefix))
	if _, err := cachedBuf.ReadFullFrom(inbound, len(prefix)); err != nil {
		t.Fatal(err)
	}

	condInbound := &testConditionalHalfCloseConn{
		Conn:       inbound,
		allowClose: true,
	}
	var wrapped net.Conn = condInbound
	halfCloser, ok := wrapped.(conditionalWriteCloser)
	if !ok {
		t.Fatal("expected conditionalWriteCloser")
	}
	wrapped = deadline.NewConn(wrapped)
	wrapped = bufio.NewCachedConn(wrapped, cachedBuf)
	wrapped = &conditionalWriteCloseConn{Conn: wrapped, writeCloser: halfCloser}

	onCloseCh := make(chan error, 1)
	manager := NewConnectionManager(context.Background(), logger.NOP())
	manager.NewConnection(
		context.Background(),
		&routeTestDialer{conn: outbound},
		wrapped,
		adapter.InboundContext{Network: N.NetworkTCP, Destination: M.SocksaddrFromNet(server.LocalAddr())},
		N.OnceClose(func(err error) { onCloseCh <- err }),
	)

	gotPrefix := make([]byte, len(prefix))
	if _, err := io.ReadFull(server, gotPrefix); err != nil {
		t.Fatalf("read sniffed prefix: %v", err)
	}
	if !bytes.Equal(gotPrefix, prefix) {
		t.Fatalf("prefix = %q, want %q", gotPrefix, prefix)
	}

	// Server half-closes its write side; client must observe EOF and still upload tail.
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("client read after server half-close: n=%d err=%v", n, err)
	}
	if condInbound.tryCloseWriteCalls.Load() != 1 || condInbound.closeCalls.Load() != 0 {
		t.Fatalf("unexpected close counts after half-close: try=%d full=%d", condInbound.tryCloseWriteCalls.Load(), condInbound.closeCalls.Load())
	}

	tail := bytes.Repeat([]byte("z"), 32*1024)
	doneRead := make(chan []byte, 1)
	readErrCh := make(chan error, 1)
	go func() {
		data, err := io.ReadAll(server)
		readErrCh <- err
		doneRead <- data
	}()
	if _, err := client.Write(tail); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("server read tail: %v", err)
	}
	if got := <-doneRead; !bytes.Equal(got, tail) {
		t.Fatalf("tail length = %d, want %d", len(got), len(tail))
	}
	select {
	case err := <-onCloseCh:
		if err != nil {
			t.Fatalf("onClose err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ConnectionManager onClose")
	}
}

func TestConditionalWriteCloseFallbackAndErrorCloseBothPeers(t *testing.T) {
	injectedErr := errors.New("injected TryCloseWrite failure")
	for _, tc := range []struct {
		name      string
		allow     bool
		returnErr error
	}{
		{name: "fallback_full_close", allow: false, returnErr: nil},
		{name: "close_write_error", allow: true, returnErr: injectedErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, inbound := routeTestTCPPair(t)
			outbound, server := routeTestTCPPair(t)
			condInbound := &testConditionalHalfCloseConn{
				Conn:       inbound,
				allowClose: tc.allow,
				returnErr:  tc.returnErr,
			}
			// Also verify closing outbound unblocks a stalled upload write.
			blockWriteStarted := make(chan struct{})
			blockOutbound := &routeBlockingWriteConn{
				Conn:         outbound,
				writeStarted: blockWriteStarted,
				unblock:      make(chan struct{}),
			}
			onCloseCh := make(chan error, 1)
			manager := NewConnectionManager(context.Background(), logger.NOP())
			manager.NewConnection(
				context.Background(),
				&routeTestDialer{conn: blockOutbound},
				condInbound,
				adapter.InboundContext{Network: N.NetworkTCP, Destination: M.SocksaddrFromNet(server.LocalAddr())},
				N.OnceClose(func(err error) { onCloseCh <- err }),
			)

			// Trigger an upload that blocks inside outbound.Write.
			if _, err := client.Write([]byte("blocked-upload")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-blockWriteStarted:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for upload write to block")
			}

			// Server closes write side -> triggers TryCloseWrite fallback/error.
			if err := server.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-onCloseCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for relay cleanup after conditional fallback/error")
			}
			if condInbound.tryCloseWriteCalls.Load() != 1 {
				t.Fatalf("tryCloseWriteCalls = %d, want 1", condInbound.tryCloseWriteCalls.Load())
			}
			if condInbound.closeCalls.Load() == 0 || blockOutbound.closeCalls.Load() == 0 {
				t.Fatalf("expected both peers closed: inbound=%d outbound=%d", condInbound.closeCalls.Load(), blockOutbound.closeCalls.Load())
			}
		})
	}
}

type testConditionalHalfCloseConn struct {
	net.Conn
	allowClose         bool
	returnErr          error
	tryCloseWriteCalls atomic.Int32
	closeCalls         atomic.Int32
}

func (c *testConditionalHalfCloseConn) TryCloseWrite() (bool, error) {
	c.tryCloseWriteCalls.Add(1)
	if !c.allowClose {
		return false, nil
	}
	if c.returnErr != nil {
		return true, c.returnErr
	}
	return true, c.Conn.(*net.TCPConn).CloseWrite()
}

func (c *testConditionalHalfCloseConn) Close() error {
	c.closeCalls.Add(1)
	return c.Conn.Close()
}

type routeBlockingWriteConn struct {
	net.Conn
	writeStarted chan struct{}
	unblock      chan struct{}
	startedOnce  atomic.Bool
	closeOnce    atomic.Bool
	closeCalls   atomic.Int32
}

func (c *routeBlockingWriteConn) Write(p []byte) (int, error) {
	if c.startedOnce.CompareAndSwap(false, true) {
		close(c.writeStarted)
	}
	<-c.unblock
	return 0, net.ErrClosed
}

func (c *routeBlockingWriteConn) Close() error {
	c.closeCalls.Add(1)
	if c.closeOnce.CompareAndSwap(false, true) {
		close(c.unblock)
	}
	return c.Conn.Close()
}

type routeTestDialer struct{ conn net.Conn }

func (d *routeTestDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}

func (*routeTestDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected packet dial")
}

func routeTestTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	for _, conn := range []*net.TCPConn{client, server} {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return client, server
}
