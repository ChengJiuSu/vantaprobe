//go:build darwin

package pmtu

import (
	"errors"
	"syscall"
)

const (
	darwinIPDontFrag   = 0x1c // IP_DONTFRAG on macOS
	darwinIPv6DontFrag = 62   // IPV6_DONTFRAG on macOS
)

func setDontFragment(raw syscall.RawConn, isIPv6 bool) error {
	var setErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		if isIPv6 {
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6DontFrag, 1)
		} else {
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPDontFrag, 1)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return setErr
}

func isMsgSizeErr(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
