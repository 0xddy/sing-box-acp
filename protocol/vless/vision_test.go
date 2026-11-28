//go:build with_utls

package vless_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
)

// Buffer writes only when the test needs a TLS record and the following raw
// bytes to arrive in the same underlying read.
type visionWire struct {
	net.Conn
	pending *bytes.Buffer
}

func (w *visionWire) Write(data []byte) (int, error) {
	if w.pending != nil {
		return w.pending.Write(data)
	}
	return w.Conn.Write(data)
}

func visionPair(t *testing.T) (*tls.Conn, *utls.Conn, *visionWire) {
	t.Helper()
	issuer := httptest.NewTLSServer(nil)
	defer issuer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	cert := issuer.TLS.Certificates[0]

	left, right := net.Pipe()
	t.Cleanup(func() { left.Close(); right.Close() })
	deadline := time.Now().Add(10 * time.Second)
	left.SetDeadline(deadline)
	right.SetDeadline(deadline)
	wire := &visionWire{Conn: left}
	client := tls.Client(wire, &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13})
	server := utls.Server(right, &utls.Config{
		Certificates: []utls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
		MinVersion:   tls.VersionTLS13, SessionTicketsDisabled: true,
	})
	clientReady := make(chan error, 1)
	go func() { clientReady <- client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-clientReady; err != nil {
		t.Fatal(err)
	}
	return client, server, wire
}

func wrapVision(t *testing.T, outer net.Conn, uuid [16]byte) *vless.VisionConn {
	t.Helper()
	conn, err := vless.NewVisionConn(outer, outer, uuid, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestVisionConcurrentReadWrite(t *testing.T) {
	client, server, _ := visionPair(t)
	id := [16]byte{1}
	fromClient, fromServer := wrapVision(t, client, id), wrapVision(t, server, id)
	results := make(chan error, 4)
	for _, direction := range []struct {
		src, dst net.Conn
		value    byte
	}{{fromClient, fromServer, 'a'}, {fromServer, fromClient, 'b'}} {
		go func() {
			for range 16 {
				if _, err := direction.src.Write([]byte{direction.value}); err != nil {
					results <- err
					return
				}
			}
			results <- nil
		}()
		go func() {
			payload := make([]byte, 16)
			_, err := io.ReadFull(direction.dst, payload)
			if err == nil && !bytes.Equal(payload, bytes.Repeat([]byte{direction.value}, len(payload))) {
				t.Errorf("received %x in direction %q", payload, direction.value)
			}
			results <- err
		}()
	}
	for range 4 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
}

func TestVisionTLS13DirectRead(t *testing.T) {
	client, server, wire := visionPair(t)
	id := [16]byte{1}
	vision := wrapVision(t, server, id)
	content := []byte("last authenticated record")
	// UUID, direct command, content length and zero padding.
	frame := append(bytes.Clone(id[:]), 2, 0, byte(len(content)), 0, 0)
	wire.pending = new(bytes.Buffer)
	if _, err := client.Write(append(frame, content...)); err != nil {
		t.Fatal(err)
	}
	// A raw 0x15 can follow the last TLS 1.3 record without being a TLS alert.
	tail := []byte{0x15, 0x44, 0xe8, 0, 2, 0xaa, 0xbb}
	packet := append(wire.pending.Bytes(), tail...)
	sent := make(chan error, 1)
	go func() { _, err := wire.Conn.Write(packet); sent <- err }()
	// Drain any alert sent by a regressed TLS implementation on the pipe.
	go io.Copy(io.Discard, wire.Conn)
	want := append(bytes.Clone(content), tail...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(vision, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("direct read = %x, want %x", got, want)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func testInnerTLSClientHello() []byte {
	return []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
}

func testInnerTLS13ServerHello() []byte {
	// Record header (5) + handshake header (4) + legacy_version (2) + random (32) +
	// session_id_len (1) + session_id (32) + cipher_suite (2) + compression (1) +
	// extensions_len (2) + supported_versions TLS 1.3 extension (6) = 87 bytes.
	record := make([]byte, 87)
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x03
	record[3] = 0x00
	record[4] = byte(len(record) - 5)
	record[5] = 0x02 // ServerHello
	record[8] = byte(len(record) - 9)
	record[9] = 0x03
	record[10] = 0x03
	record[43] = 32
	record[76] = 0x13
	record[77] = 0x01 // TLS_AES_128_GCM_SHA256
	record[79] = 0x00
	record[80] = 0x06
	copy(record[81:], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
	return record
}

func testInnerTLSAppData(tag byte, bodyLen int) []byte {
	buf := make([]byte, 5+bodyLen)
	buf[0] = 0x17
	buf[1] = 0x03
	buf[2] = 0x03
	buf[3] = byte(bodyLen >> 8)
	buf[4] = byte(bodyLen)
	for i := 5; i < len(buf); i++ {
		buf[i] = tag
	}
	return buf
}

func testVisionTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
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
	deadline := time.Now().Add(10 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	return client, server
}

type controlledDirectWire struct {
	net.Conn
	mu          sync.Mutex
	onWrite     func(index int, p []byte, base net.Conn) (int, error)
	writeCount  int
	closed      atomic.Bool
	closeCh     chan struct{}
	closeOnce   sync.Once
	postMark    atomic.Bool
	postWrites  atomic.Int32
}

func newControlledDirectWire(conn net.Conn) *controlledDirectWire {
	return &controlledDirectWire{
		Conn:    conn,
		closeCh: make(chan struct{}),
	}
}

func (w *controlledDirectWire) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writeCount++
	idx := w.writeCount
	hook := w.onWrite
	w.mu.Unlock()
	if w.postMark.Load() {
		w.postWrites.Add(1)
	}
	if hook != nil {
		return hook(idx, p, w.Conn)
	}
	return w.Conn.Write(p)
}

func (w *controlledDirectWire) Close() error {
	w.closed.Store(true)
	w.closeOnce.Do(func() { close(w.closeCh) })
	return w.Conn.Close()
}

func visionPairWithCustomClientWire(t *testing.T) (*tls.Conn, *utls.Conn, *controlledDirectWire) {
	t.Helper()
	issuer := httptest.NewTLSServer(nil)
	defer issuer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	cert := issuer.TLS.Certificates[0]

	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	deadline := time.Now().Add(10 * time.Second)
	_ = left.SetDeadline(deadline)
	_ = right.SetDeadline(deadline)
	wire := newControlledDirectWire(left)
	client := tls.Client(wire, &tls.Config{
		RootCAs:                     roots,
		ServerName:                  "example.com",
		MinVersion:                  tls.VersionTLS13,
		DynamicRecordSizingDisabled: true,
	})
	server := utls.Server(right, &utls.Config{
		Certificates:                []utls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
		MinVersion:                  tls.VersionTLS13,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
	})
	clientReady := make(chan error, 1)
	go func() { clientReady <- client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-clientReady; err != nil {
		t.Fatal(err)
	}
	return client, server, wire
}

// primeVisionForDirectWrite completes inner ClientHello + TLS 1.3 ServerHello
// exchange so the next TLS ApplicationData write on clientVision triggers
// commandPaddingDirect.
func primeVisionForDirectWrite(t *testing.T, clientVision, serverVision *vless.VisionConn) {
	t.Helper()
	ch := testInnerTLSClientHello()
	sh := testInnerTLS13ServerHello()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(ch))
		_, err := io.ReadFull(serverVision, buf)
		errCh <- err
	}()
	if _, err := clientVision.Write(ch); err != nil {
		t.Fatalf("write inner client hello: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("read inner client hello: %v", err)
	}

	go func() {
		buf := make([]byte, len(sh))
		_, err := io.ReadFull(clientVision, buf)
		errCh <- err
	}()
	if _, err := serverVision.Write(sh); err != nil {
		t.Fatalf("write inner server hello: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("read inner server hello: %v", err)
	}
}

func TestVisionDirectWriteSwitchFailureAndConcurrentClose(t *testing.T) {
	t.Run("outer_zero_byte_failure", func(t *testing.T) {
		client, server, wire := visionPairWithCustomClientWire(t)
		id := [16]byte{2}
		clientVision, serverVision := wrapVision(t, client, id), wrapVision(t, server, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		injectedErr := errors.New("outer direct write zero-byte failure")
		wire.mu.Lock()
		wire.onWrite = func(_ int, _ []byte, _ net.Conn) (int, error) {
			wire.postMark.Store(true)
			return 0, injectedErr
		}
		wire.mu.Unlock()

		appData := testInnerTLSAppData('A', 64)
		if _, err := clientVision.Write(appData); !errors.Is(err, injectedErr) {
			t.Fatalf("Direct Write err = %v, want %v", err, injectedErr)
		}
		if !wire.closed.Load() {
			t.Fatal("failed direct transition did not abort underlying transport")
		}
		if closed, err := clientVision.TryCloseWrite(); closed || err != nil {
			t.Fatalf("TryCloseWrite after failed direct transition = (%v, %v), want (false, nil)", closed, err)
		}
		if _, err := clientVision.Write([]byte("must-not-write-raw")); !errors.Is(err, injectedErr) {
			t.Fatalf("subsequent Write err = %v, want %v", err, injectedErr)
		}
		_ = clientVision.Close()
		if got := wire.postWrites.Load(); got != 0 {
			t.Fatalf("writes after failed direct transition = %d, want 0 (no raw writes or outer TLS alerts)", got)
		}
	})

	t.Run("outer_partial_write_failure", func(t *testing.T) {
		client, server, wire := visionPairWithCustomClientWire(t)
		id := [16]byte{3}
		clientVision, serverVision := wrapVision(t, client, id), wrapVision(t, server, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		// Drain partial bytes so net.Pipe write doesn't block.
		go io.Copy(io.Discard, serverVision)

		injectedErr := errors.New("outer direct partial write failure")
		wire.mu.Lock()
		wire.onWrite = func(_ int, p []byte, base net.Conn) (int, error) {
			n, _ := base.Write(p[:5])
			wire.postMark.Store(true)
			return n, injectedErr
		}
		wire.mu.Unlock()

		appData := testInnerTLSAppData('B', 64)
		if _, err := clientVision.Write(appData); !errors.Is(err, injectedErr) {
			t.Fatalf("Direct partial Write err = %v, want %v", err, injectedErr)
		}
		if !wire.closed.Load() {
			t.Fatal("partial outer direct write did not abort underlying transport")
		}
		if closed, err := clientVision.TryCloseWrite(); closed || err != nil {
			t.Fatalf("TryCloseWrite after partial failure = (%v, %v), want (false, nil)", closed, err)
		}
		if _, err := clientVision.Write([]byte("must-not-retry")); !errors.Is(err, injectedErr) {
			t.Fatalf("subsequent Write err = %v, want %v", err, injectedErr)
		}
		_ = clientVision.Close()
		if got := wire.postWrites.Load(); got != 0 {
			t.Fatalf("writes after partial direct failure = %d, want 0", got)
		}
	})

	t.Run("concurrent_close_after_peer_receives_direct_frame", func(t *testing.T) {
		client, server, wire := visionPairWithCustomClientWire(t)
		id := [16]byte{4}
		clientVision, serverVision := wrapVision(t, client, id), wrapVision(t, server, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		// Build a 2-chunk payload so buffers[0] is outer Direct frame and buffers[1] would be raw.
		chunk1 := testInnerTLSAppData('C', 4091) // 4096 bytes
		chunk2 := testInnerTLSAppData('D', 4100) // 4105 bytes -> total 8201 >= 8171
		payload := append(bytes.Clone(chunk1), chunk2...)

		peerReadChunk1 := make(chan error, 1)
		go func() {
			got := make([]byte, len(chunk1))
			_, err := io.ReadFull(serverVision, got)
			if err == nil && !bytes.Equal(got, chunk1) {
				err = errors.New("chunk1 mismatch")
			}
			peerReadChunk1 <- err
		}()

		releaseWrite := make(chan struct{})
		directWireReturned := make(chan error, 1)
		var directHookOnce sync.Once
		wire.mu.Lock()
		wire.onWrite = func(_ int, p []byte, base net.Conn) (int, error) {
			n, err := base.Write(p)
			directHookOnce.Do(func() {
				// Wait until peer has actually received and decoded the complete Direct frame.
				peerErr := <-peerReadChunk1
				wire.postMark.Store(true)
				directWireReturned <- peerErr
				<-releaseWrite
			})
			return n, err
		}
		wire.mu.Unlock()

		writeErrCh := make(chan error, 1)
		go func() {
			_, err := clientVision.Write(payload)
			writeErrCh <- err
		}()

		select {
		case peerErr := <-directWireReturned:
			if peerErr != nil {
				close(releaseWrite)
				t.Fatalf("peer read direct frame: %v", peerErr)
			}
		case <-time.After(3 * time.Second):
			close(releaseWrite)
			t.Fatal("timed out waiting for peer to receive Direct frame")
		}

		// Close concurrently while clientVision.Write has not yet committed visionWriteDirect.
		// Must not block on writeAccess and must NOT write an outer TLS close_notify alert.
		closeDone := make(chan error, 1)
		go func() { closeDone <- clientVision.Close() }()
		select {
		case <-closeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("Close blocked while Direct Write was paused")
		}
		close(releaseWrite)

		select {
		case err := <-writeErrCh:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write after concurrent Close err = %v, want net.ErrClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Write did not finish after release")
		}

		if got := wire.postWrites.Load(); got != 0 {
			t.Fatalf("wire writes after Direct frame during concurrent Close = %d, want 0 (no outer TLS alert or raw write)", got)
		}
	})

	t.Run("first_raw_write_failure_after_outer_direct_commit", func(t *testing.T) {
		client, server, wire := visionPairWithCustomClientWire(t)
		id := [16]byte{5}
		clientVision, serverVision := wrapVision(t, client, id), wrapVision(t, server, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		chunk1 := testInnerTLSAppData('E', 4091)
		chunk2 := testInnerTLSAppData('F', 4100)
		payload := append(bytes.Clone(chunk1), chunk2...)

		peerReadChunk1 := make(chan error, 1)
		go func() {
			got := make([]byte, len(chunk1))
			_, err := io.ReadFull(serverVision, got)
			peerReadChunk1 <- err
		}()

		rawErr := errors.New("first raw write failed")
		var outerDone atomic.Bool
		wire.mu.Lock()
		wire.onWrite = func(_ int, p []byte, base net.Conn) (int, error) {
			if !outerDone.Swap(true) {
				return base.Write(p)
			}
			wire.postMark.Store(true)
			return 0, rawErr
		}
		wire.mu.Unlock()

		if _, err := clientVision.Write(payload); !errors.Is(err, rawErr) {
			t.Fatalf("Write with failing raw tail err = %v, want %v", err, rawErr)
		}
		if err := <-peerReadChunk1; err != nil {
			t.Fatalf("peer read outer Direct chunk1: %v", err)
		}
		// Close must close raw netConn directly without writing an outer TLS close_notify.
		_ = clientVision.Close()
		if got := wire.postWrites.Load(); got != 0 {
			t.Fatalf("wire writes after raw tail failure = %d, want 0 (Close must not send outer TLS alert)", got)
		}
	})

	t.Run("close_interrupts_blocked_direct_write", func(t *testing.T) {
		client, server, wire := visionPairWithCustomClientWire(t)
		id := [16]byte{6}
		clientVision, serverVision := wrapVision(t, client, id), wrapVision(t, server, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		entered := make(chan struct{})
		wire.mu.Lock()
		wire.onWrite = func(_ int, _ []byte, _ net.Conn) (int, error) {
			wire.postMark.Store(true)
			close(entered)
			<-wire.closeCh
			return 0, net.ErrClosed
		}
		wire.mu.Unlock()

		writeErrCh := make(chan error, 1)
		go func() {
			_, err := clientVision.Write(testInnerTLSAppData('G', 64))
			writeErrCh <- err
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("Direct write did not reach underlying transport")
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- clientVision.Close() }()
		select {
		case <-closeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("Close deadlocked waiting for blocked Direct Write")
		}
		select {
		case err := <-writeErrCh:
			if err == nil {
				t.Fatal("blocked Direct Write unexpectedly succeeded after Close")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked Direct Write was not interrupted by Close")
		}
		if got := wire.postWrites.Load(); got != 0 {
			t.Fatalf("wire writes after interrupted Direct Write = %d, want 0", got)
		}
	})
}

func visionTCPPair(t *testing.T) (*tls.Conn, *utls.Conn, *net.TCPConn, *net.TCPConn) {
	t.Helper()
	issuer := httptest.NewTLSServer(nil)
	defer issuer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	cert := issuer.TLS.Certificates[0]

	clientTCP, serverTCP := testVisionTCPPair(t)
	client := tls.Client(clientTCP, &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13})
	server := utls.Server(serverTCP, &utls.Config{
		Certificates:           []utls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	clientReady := make(chan error, 1)
	go func() { clientReady <- client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-clientReady; err != nil {
		t.Fatal(err)
	}
	return client, server, clientTCP, serverTCP
}

func TestVisionTryCloseWriteAndCloseWrite(t *testing.T) {
	t.Run("direct_tcp_half_close_and_idempotent", func(t *testing.T) {
		clientTLS, serverTLS, _, _ := visionTCPPair(t)
		id := [16]byte{7}
		clientVision, serverVision := wrapVision(t, clientTLS, id), wrapVision(t, serverTLS, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		// Commit Direct in both directions.
		cFirst := testInnerTLSAppData('c', 128)
		sFirst := testInnerTLSAppData('s', 128)
		errCh := make(chan error, 2)
		go func() {
			buf := make([]byte, len(cFirst))
			_, err := io.ReadFull(serverVision, buf)
			if err == nil && !bytes.Equal(buf, cFirst) {
				err = errors.New("cFirst mismatch")
			}
			errCh <- err
		}()
		if _, err := clientVision.Write(cFirst); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		go func() {
			buf := make([]byte, len(sFirst))
			_, err := io.ReadFull(clientVision, buf)
			if err == nil && !bytes.Equal(buf, sFirst) {
				err = errors.New("sFirst mismatch")
			}
			errCh <- err
		}()
		if _, err := serverVision.Write(sFirst); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		// Client writes raw tail and half-closes write side.
		tail := []byte("client-before-fin")
		if _, err := clientVision.Write(tail); err != nil {
			t.Fatal(err)
		}
		closed, err := clientVision.TryCloseWrite()
		if !closed || err != nil {
			t.Fatalf("first TryCloseWrite = (%v, %v), want (true, nil)", closed, err)
		}
		// Repeated half-close must be idempotent and never close the active read side.
		if closed, err := clientVision.TryCloseWrite(); !closed || err != nil {
			t.Fatalf("second TryCloseWrite = (%v, %v), want (true, nil)", closed, err)
		}
		if err := clientVision.CloseWrite(); err != nil {
			t.Fatalf("repeated CloseWrite err = %v, want nil", err)
		}
		if _, err := clientVision.Write([]byte("after-fin")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after TryCloseWrite err = %v, want net.ErrClosed", err)
		}

		gotClient, err := io.ReadAll(serverVision)
		if err != nil || !bytes.Equal(gotClient, tail) {
			t.Fatalf("server read after client FIN = (%q, %v), want (%q, nil)", gotClient, err, tail)
		}

		// Reverse direction must remain fully operational after client TCP FIN.
		reply := []byte("server-after-client-fin")
		if _, err := serverVision.Write(reply); err != nil {
			t.Fatalf("server write after client FIN: %v", err)
		}
		if closed, err := serverVision.TryCloseWrite(); !closed || err != nil {
			t.Fatalf("server TryCloseWrite = (%v, %v), want (true, nil)", closed, err)
		}
		gotReply, err := io.ReadAll(clientVision)
		if err != nil || !bytes.Equal(gotReply, reply) {
			t.Fatalf("client read after client FIN = (%q, %v), want (%q, nil)", gotReply, err, reply)
		}
	})

	t.Run("non_direct_returns_false_without_closing", func(t *testing.T) {
		clientTLS, serverTLS, _, _ := visionTCPPair(t)
		id := [16]byte{8}
		clientVision, serverVision := wrapVision(t, clientTLS, id), wrapVision(t, serverTLS, id)

		closed, err := clientVision.TryCloseWrite()
		if closed || err != nil {
			t.Fatalf("non-direct TryCloseWrite = (%v, %v), want (false, nil)", closed, err)
		}
		// Connection must remain open so the caller can own full close.
		msg := []byte("still-open")
		errCh := make(chan error, 1)
		go func() {
			buf := make([]byte, len(msg))
			_, err := io.ReadFull(serverVision, buf)
			if err == nil && !bytes.Equal(buf, msg) {
				err = errors.New("mismatch")
			}
			errCh <- err
		}()
		if _, err := clientVision.Write(msg); err != nil {
			t.Fatalf("write after non-direct TryCloseWrite: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("read after non-direct TryCloseWrite: %v", err)
		}
		// Direct CloseWrite fallback on non-direct closes the connection.
		if err := clientVision.CloseWrite(); err != nil {
			t.Fatalf("non-direct CloseWrite fallback: %v", err)
		}
		if n, err := serverVision.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("server read after non-direct CloseWrite fallback = (%d, %v), want EOF/error", n, err)
		}
	})

	t.Run("non_tcp_underlying_returns_false", func(t *testing.T) {
		clientTLS, serverTLS, _ := visionPairWithCustomClientWire(t)
		id := [16]byte{9}
		clientVision, serverVision := wrapVision(t, clientTLS, id), wrapVision(t, serverTLS, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		appData := testInnerTLSAppData('p', 64)
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, len(appData))
			_, err := io.ReadFull(serverVision, buf)
			done <- err
		}()
		if _, err := clientVision.Write(appData); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if closed, err := clientVision.TryCloseWrite(); closed || err != nil {
			t.Fatalf("net.Pipe direct TryCloseWrite = (%v, %v), want (false, nil)", closed, err)
		}
	})

	t.Run("direct_tcp_closewrite_syscall_error", func(t *testing.T) {
		clientTLS, serverTLS, clientTCP, _ := visionTCPPair(t)
		id := [16]byte{10}
		clientVision, serverVision := wrapVision(t, clientTLS, id), wrapVision(t, serverTLS, id)
		primeVisionForDirectWrite(t, clientVision, serverVision)

		appData := testInnerTLSAppData('e', 64)
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, len(appData))
			_, err := io.ReadFull(serverVision, buf)
			done <- err
		}()
		if _, err := clientVision.Write(appData); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// Close underlying TCP fd directly while VisionConn still holds visionWriteDirect.
		_ = clientTCP.Close()
		closed, err := clientVision.TryCloseWrite()
		if !closed || err == nil {
			t.Fatalf("TryCloseWrite on closed TCP fd = (%v, %v), want (true, non-nil err)", closed, err)
		}
	})
}

type scriptedReadStep struct {
	data []byte
	err  error
}

type scriptedReadConn struct {
	steps []scriptedReadStep
	index int
}

func (c *scriptedReadConn) Read(p []byte) (int, error) {
	if c.index >= len(c.steps) {
		return 0, io.EOF
	}
	step := c.steps[c.index]
	c.index++
	n := copy(p, step.data)
	return n, step.err
}

func (c *scriptedReadConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *scriptedReadConn) Close() error                       { return nil }
func (c *scriptedReadConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *scriptedReadConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *scriptedReadConn) SetDeadline(time.Time) error        { return nil }
func (c *scriptedReadConn) SetReadDeadline(time.Time) error    { return nil }
func (c *scriptedReadConn) SetWriteDeadline(time.Time) error   { return nil }

func makeVisionFrame(uuid *[16]byte, command byte, content []byte, paddingLen int) []byte {
	var out []byte
	if uuid != nil {
		out = append(out, uuid[:]...)
	}
	out = append(out,
		command,
		byte(len(content)>>8), byte(len(content)),
		byte(paddingLen>>8), byte(paddingLen),
	)
	out = append(out, content...)
	out = append(out, bytes.Repeat([]byte{0xee}, paddingLen)...)
	return out
}

func newScriptedVisionConn(t *testing.T, id [16]byte, outerSteps []scriptedReadStep, rawSteps []scriptedReadStep) *vless.VisionConn {
	t.Helper()
	outer := &scriptedReadConn{steps: outerSteps}
	raw := &scriptedReadConn{steps: rawSteps}
	tlsShell := tls.Client(raw, &tls.Config{ServerName: "example.com"})
	vision, err := vless.NewVisionConn(outer, tlsShell, id, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	return vision
}

func TestVisionReadDataWithError(t *testing.T) {
	id := [16]byte{0x11, 0x22, 0x33}
	for _, bufSize := range []int{8191, 8192, 8193} {
		t.Run(fmt.Sprintf("buf_%d", bufSize), func(t *testing.T) {
			t.Run("padding_frame_with_eof", func(t *testing.T) {
				want := []byte("decoded-application-tail")
				frame := makeVisionFrame(&id, 0, want, 17)
				vision := newScriptedVisionConn(t, id, []scriptedReadStep{{data: frame, err: io.EOF}}, nil)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], want) {
					t.Fatalf("Read1 = (%q, %v), want (%q, nil)", buf[:n], err, want)
				}
				// Zero-length read must not consume the pending error.
				if n0, err0 := vision.Read(nil); n0 != 0 || err0 != nil {
					t.Fatalf("zero-len Read = (%d, %v), want (0, nil)", n0, err0)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("Read2 = (%d, %v), want (0, io.EOF)", n, err)
				}
			})

			t.Run("padding_frame_with_timeout_and_retry", func(t *testing.T) {
				want1 := []byte("first-frame-before-timeout")
				want2 := []byte("second-frame-after-retry")
				frame1 := makeVisionFrame(&id, 0, want1, 9)
				frame2 := makeVisionFrame(nil, 1, want2, 5)
				vision := newScriptedVisionConn(t, id, []scriptedReadStep{
					{data: frame1, err: os.ErrDeadlineExceeded},
					{data: frame2, err: nil},
				}, nil)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], want1) {
					t.Fatalf("Read1 = (%q, %v), want (%q, nil)", buf[:n], err, want1)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("Read2 = (%d, %v), want (0, deadline exceeded)", n, err)
				}
				n, err = vision.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], want2) {
					t.Fatalf("Read3 after retry = (%q, %v), want (%q, nil)", buf[:n], err, want2)
				}
			})

			t.Run("truncated_header_returns_unexpected_eof", func(t *testing.T) {
				frame1 := makeVisionFrame(&id, 0, []byte("ok"), 3)
				truncated := append(frame1, 0x00, 0x00, 0x10) // 3 of 5 header bytes
				vision := newScriptedVisionConn(t, id, []scriptedReadStep{{data: truncated, err: io.EOF}}, nil)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || string(buf[:n]) != "ok" {
					t.Fatalf("Read1 = (%q, %v), want (\"ok\", nil)", buf[:n], err)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("Read2 = (%d, %v), want (0, ErrUnexpectedEOF)", n, err)
				}
			})

			t.Run("truncated_content_returns_unexpected_eof", func(t *testing.T) {
				// Header declares 20 bytes content, only 8 bytes provided before EOF.
				var truncated []byte
				truncated = append(truncated, id[:]...)
				truncated = append(truncated, 0, 0, 20, 0, 4)
				truncated = append(truncated, []byte("12345678")...)
				vision := newScriptedVisionConn(t, id, []scriptedReadStep{{data: truncated, err: io.EOF}}, nil)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || string(buf[:n]) != "12345678" {
					t.Fatalf("Read1 = (%q, %v), want (\"12345678\", nil)", buf[:n], err)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("Read2 = (%d, %v), want (0, ErrUnexpectedEOF)", n, err)
				}
			})

			t.Run("truncated_padding_returns_unexpected_eof", func(t *testing.T) {
				// Header declares 5 bytes content and 10 bytes padding, only 2 padding bytes arrive.
				var truncated []byte
				truncated = append(truncated, id[:]...)
				truncated = append(truncated, 0, 0, 5, 0, 10)
				truncated = append(truncated, []byte("hello")...)
				truncated = append(truncated, 0xee, 0xee)
				vision := newScriptedVisionConn(t, id, []scriptedReadStep{{data: truncated, err: io.EOF}}, nil)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || string(buf[:n]) != "hello" {
					t.Fatalf("Read1 = (%q, %v), want (\"hello\", nil)", buf[:n], err)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("Read2 = (%d, %v), want (0, ErrUnexpectedEOF)", n, err)
				}
			})

			t.Run("direct_frame_with_eof_hands_off_to_raw_tail", func(t *testing.T) {
				content := []byte("direct-frame-content")
				rawTail := []byte{0x15, 0x44, 0xe8, 0x00, 0x02, 0xaa, 0xbb}
				frame := makeVisionFrame(&id, 2, content, 12)
				vision := newScriptedVisionConn(
					t,
					id,
					[]scriptedReadStep{{data: frame, err: io.EOF}},
					[]scriptedReadStep{{data: rawTail, err: io.EOF}},
				)

				buf := make([]byte, bufSize)
				var got []byte
				for {
					n, err := vision.Read(buf)
					if n > 0 {
						got = append(got, buf[:n]...)
					}
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						t.Fatalf("unexpected err = %v", err)
					}
				}
				want := append(bytes.Clone(content), rawTail...)
				if !bytes.Equal(got, want) {
					t.Fatalf("direct handoff bytes = %x, want %x", got, want)
				}
			})

			t.Run("direct_frame_with_auth_error_rejects_raw_tail", func(t *testing.T) {
				content := []byte("frame-before-auth-err")
				authErr := errors.New("tls: bad record MAC")
				frame := makeVisionFrame(&id, 2, content, 6)
				vision := newScriptedVisionConn(
					t,
					id,
					[]scriptedReadStep{{data: frame, err: authErr}},
					[]scriptedReadStep{{data: []byte("UNVERIFIED-RAW-BYTES"), err: nil}},
				)

				buf := make([]byte, bufSize)
				n, err := vision.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], content) {
					t.Fatalf("Read1 = (%q, %v), want (%q, nil)", buf[:n], err, content)
				}
				n, err = vision.Read(buf)
				if n != 0 || !errors.Is(err, authErr) {
					t.Fatalf("Read2 = (%d, %v), want (0, authErr)", n, err)
				}
			})

			t.Run("passthrough_after_padding_end_with_eof", func(t *testing.T) {
				// Exhaust filter packets by sending non-TLS frames + commandPaddingEnd, then passthrough.
				endFrame := makeVisionFrame(&id, 1, []byte("end"), 4)
				plain := []byte("passthrough-payload-with-eof")
				steps := []scriptedReadStep{{data: endFrame, err: nil}}
				for range 8 {
					steps = append(steps, scriptedReadStep{data: []byte("x"), err: nil})
				}
				steps = append(steps, scriptedReadStep{data: plain, err: io.EOF})
				vision := newScriptedVisionConn(t, id, steps, nil)

				buf := make([]byte, bufSize)
				var got []byte
				for {
					n, err := vision.Read(buf)
					if n > 0 {
						got = append(got, buf[:n]...)
					}
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						t.Fatalf("unexpected err: %v", err)
					}
				}
				want := append([]byte("endxxxxxxxx"), plain...)
				if !bytes.Equal(got, want) {
					t.Fatalf("passthrough bytes = %q, want %q", got, want)
				}
			})
		})
	}
}
