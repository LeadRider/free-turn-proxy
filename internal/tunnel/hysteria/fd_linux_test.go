//go:build linux

package hysteria

import (
	"bytes"
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
)

// socketPair возвращает две стороны датаграммного канала: одна - "приложение",
// вторая - дескриптор TUN, который получает бэкенд.
func socketPair(t *testing.T) (int, int) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fds[0], fds[1]
}

func TestBackendUpFDForwardsOverKernelDescriptor(t *testing.T) {
	serverAddr, _ := startServer(t)
	tcpEcho := echoTCP(t)
	udpEcho := echoUDP(t)

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	appFD, tunFD := socketPair(t)
	appEP, err := fdbased.New(&fdbased.Options{FDs: []int{appFD}, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { appEP.Close() })

	b := New(Deps{Factory: &pcFactory{pc: pc}})
	b.rewrite = func(dst string) string {
		_, port, _ := net.SplitHostPort(dst)
		if port == "443" {
			return tcpEcho.Addr().String()
		}
		return udpEcho.LocalAddr().String()
	}
	if upErr := b.UpFD(Config{
		Server:     serverAddr.String(),
		Password:   "secret",
		ServerName: "test",
		Insecure:   true,
	}, tunFD, 1280); upErr != nil {
		t.Fatalf("up: %v", upErr)
	}
	t.Cleanup(func() { _ = b.Down() })

	phone := phoneStack(t, appEP)

	conn, err := gonet.DialTCP(phone, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	msg := []byte("tcp over kernel fd")
	if _, writeErr := conn.Write(msg); writeErr != nil {
		t.Fatalf("tcp write: %v", writeErr)
	}
	got := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, readErr := io.ReadFull(conn, got); readErr != nil {
		t.Fatalf("tcp read: %v", readErr)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo mismatch: %q", got)
	}

	uconn, err := gonet.DialUDP(phone, nil, &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer func() { _ = uconn.Close() }()
	umsg := []byte("udp over kernel fd")
	if _, writeErr := uconn.Write(umsg); writeErr != nil {
		t.Fatalf("udp write: %v", writeErr)
	}
	ubuf := make([]byte, 256)
	_ = uconn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := uconn.Read(ubuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(ubuf[:n], umsg) {
		t.Fatalf("udp echo mismatch: %q", ubuf[:n])
	}
}
