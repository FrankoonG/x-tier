//go:build windows

package buf

import (
	"net"
	"sync"
	"testing"
	"time"
)

type observedWindowsTCPReader struct {
	*net.TCPConn
	entered chan struct{}
	once    sync.Once
}

func (c *observedWindowsTCPReader) Read(payload []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	return c.TCPConn.Read(payload)
}

func TestWindowsNativeReaderCloseUnblocksTCP(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	connection := &observedWindowsTCPReader{TCPConn: server, entered: make(chan struct{})}
	reader := NewReader(connection)
	if _, unsafe := reader.(*ReadVReader); unsafe {
		t.Fatal("Windows network reads must retain the Go poller's interruptible I/O")
	}
	readDone := make(chan error, 1)
	go func() {
		data, err := reader.ReadMultiBuffer()
		ReleaseMulti(data)
		readDone <- err
	}()
	select {
	case <-connection.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("native network Read was not entered")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- server.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not release the native network reader")
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("closed reader unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("network read remained blocked after Close")
	}
}
