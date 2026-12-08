//go:build !linux

package gate

import "net"

// checkPeer relies on the socket file mode only outside Linux.
func checkPeer(net.Conn) error { return nil }
