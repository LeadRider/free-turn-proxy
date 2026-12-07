//go:build linux

package hysteria

import (
	"fmt"

	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// newFDEndpoint оборачивает дескриптор TUN в link-endpoint, читает и пишет IP-пакеты.
func newFDEndpoint(fd, mtu int) (stack.LinkEndpoint, error) {
	if mtu <= 0 || mtu > 65535 {
		return nil, fmt.Errorf("hysteria: invalid MTU %d", mtu)
	}
	return fdbased.New(&fdbased.Options{
		FDs: []int{fd},
		MTU: uint32(mtu), //nolint:gosec // mtu is range-checked above.
	})
}
