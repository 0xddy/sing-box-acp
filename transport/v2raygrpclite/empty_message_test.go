package v2raygrpclite

import (
	"bytes"
	"io"
	"testing"
)

func TestReadSkipsEmptyMessages(t *testing.T) {
	var wire bytes.Buffer
	conn := newGunConn(&wire, &wire, nil)
	for _, s := range []string{"first", "payload"} {
		wire.Write(make([]byte, 5)) // Empty gRPC message.
		if _, err := conn.Write(nil); err != nil {
			t.Fatal(err)
		} // Empty Tun data field.
		if _, err := conn.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	var got bytes.Buffer
	for {
		var b [3]byte
		n, err := conn.Read(b[:])
		got.Write(b[:n])
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			t.Fatalf("read n=%d, err=%v", n, err)
		}
	}
	if got.String() != "firstpayload" {
		t.Fatalf("stream corrupted: %q", got.String())
	}
}
