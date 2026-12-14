package hysteria2

import "testing"

func TestBadDatagramDoesNotCloseSession(t *testing.T) {
	env := startTestService(t, []testUserIdentity{{user: "user", generation: 1}}, []string{"password"})
	client := env.newClient(t, "password")
	stream := dialTestStream(t, client)
	packets := listenTestPacketConn(t, client)
	assertStreamEchoes(t, stream, "before")
	assertPacketEchoes(t, packets, "before")
	session := client.conn
	if err := session.quicConn.SendDatagram([]byte{0}); err != nil {
		t.Fatal(err)
	}
	assertPacketEchoes(t, packets, "after")
	assertStreamEchoes(t, stream, "after")
	if session != client.conn || session.quicConn.Context().Err() != nil {
		t.Fatal("original session did not survive")
	}
}
