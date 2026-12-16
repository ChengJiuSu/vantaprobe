//go:build windows

package pmtu

import (
	"errors"
	"syscall"
)

const (
	winIPDontFragment = 14
	winWSAEmsgSize    = syscall.Errno(10040)
)

func setDontFragment(raw syscall.RawConn, isIPv6 bool) error {
	var setErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		if isIPv6 {
			setErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, winIPDontFragment, 1)
		} else {
			setErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPDontFragment, 1)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return setErr
}

func isMsgSizeErr(err error) bool {
	return errors.Is(err, winWSAEmsgSize)
}
