package dataplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func meshPacketExchange(connection net.Conn, payload []byte) error {
	if writer, ok := connection.(buf.Writer); ok {
		// Xray's net.Conn.Write splits at buf.Size; UDP needs one whole buffer.
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), payload...))}); err != nil {
			return err
		}
	} else {
		n, err := connection.Write(payload)
		if err != nil {
			return err
		}
		if n != len(payload) {
			return io.ErrShortWrite
		}
	}
	if reader, ok := connection.(buf.Reader); ok {
		packets, err := reader.ReadMultiBuffer()
		defer buf.ReleaseMulti(packets)
		if err != nil {
			return err
		}
		if len(packets) != 1 || !bytes.Equal(packets[0].Bytes(), payload) {
			return errors.New("UDP echo did not preserve a complete datagram")
		}
		return nil
	}
	response := make([]byte, len(payload)+1)
	n, err := connection.Read(response)
	if err != nil {
		return err
	}
	if !bytes.Equal(response[:n], payload) {
		return errors.New("UDP echo checksum mismatch")
	}
	return nil
}

func meshProtocolPacketSequence(t *testing.T, fixture meshProtocolFixture, target string, sizes []int) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	connection, closeClient, err := meshProtocolDial(t, fixture, "udp", target, false, ctx)
	defer closeClient()
	if err != nil {
		return err
	}
	defer connection.Close()
	done := make(chan error, 1)
	go func() {
		for _, size := range sizes {
			if err := meshPacketExchange(connection, bytes.Repeat([]byte{byte(size + 23)}, size)); err != nil {
				done <- fmt.Errorf("size=%d: %w", size, err)
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = connection.Close()
		return ctx.Err()
	}
}
