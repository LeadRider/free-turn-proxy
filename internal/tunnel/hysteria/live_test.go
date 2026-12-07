package hysteria

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
)

// TestLiveServer подключается к внешнему серверу Hysteria2, поднятому установщиком.
// Запускается только при HY_LIVE_INFO (путь к client.json) и HY_LIVE_SERVER (host:port).
func TestLiveServer(t *testing.T) {
	infoPath, server := os.Getenv("HY_LIVE_INFO"), os.Getenv("HY_LIVE_SERVER")
	if infoPath == "" || server == "" {
		t.Skip("HY_LIVE_INFO/HY_LIVE_SERVER не заданы")
	}
	//nolint:gosec // the path is supplied by the operator running the live test.
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Password  string `json:"password"`
		PinSHA256 string `json:"pinSHA256"`
	}
	if unmarshalErr := json.Unmarshal(raw, &info); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}

	var lc net.ListenConfig
	echo, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		for {
			c, acceptErr := echo.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()

	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	b := New(Deps{Factory: &pcFactory{pc: pc}})
	if upErr := b.Up(Config{Server: server, Password: info.Password, PinSHA256: info.PinSHA256}, channel.New(16, 1280, "")); upErr != nil {
		t.Fatalf("up: %v", upErr)
	}
	defer func() { _ = b.Down() }()

	conn, err := b.cli.TCP(echo.Addr().String())
	if err != nil {
		t.Fatalf("tcp via hysteria: %v", err)
	}
	defer func() { _ = conn.Close() }()
	msg := []byte("live hysteria2 round trip")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, writeErr := conn.Write(msg); writeErr != nil {
		t.Fatal(writeErr)
	}
	got := make([]byte, len(msg))
	if _, readErr := io.ReadFull(conn, got); readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
}
