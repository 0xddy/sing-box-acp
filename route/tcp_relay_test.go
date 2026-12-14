package route

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"testing"
	"time"
)

// A one-way FIN must not end the other direction while it is still moving data.
func TestHalfCloseIdleCleanup(t *testing.T) {
	for _, remoteFIN := range []bool{false, true} {
		name := "local-fin"
		if remoteFIN {
			name = "remote-fin"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, local := routeTestTCPPair(t)
			remote, server := routeTestTCPPair(t)
			manager := NewConnectionManager(context.Background(), logger.NOP())
			manager.halfCloseIdle = 300 * time.Millisecond
			closed := make(chan error, 2)
			manager.NewConnection(t.Context(), &routeTestDialer{conn: remote}, local, adapter.InboundContext{Network: "tcp", Destination: M.SocksaddrFromNet(server.LocalAddr())}, func(e error) { closed <- e })
			sender, receiver := server, client
			if remoteFIN {
				sender, receiver = client, server
			}
			if err := receiver.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var got [1]byte
			if n, e := sender.Read(got[:]); n != 0 || e != io.EOF {
				t.Fatalf("expected FIN, got %d %v", n, e)
			}
			for i := byte(1); i <= 6; i++ {
				time.Sleep(80 * time.Millisecond)
				if _, err := sender.Write([]byte{i}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(receiver, got[:]); err != nil || got[0] != i {
					t.Fatalf("tail lost: %d %v", got[0], err)
				}
			}
			select {
			case <-closed:
				t.Fatal("active relay was closed")
			case <-time.After(120 * time.Millisecond):
			}
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("silent peer retained a half-closed relay")
			}
			if n, e := receiver.Read(got[:]); n != 0 || e != io.EOF {
				t.Fatalf("remaining side did not close: %d %v", n, e)
			}
		})
	}
}
