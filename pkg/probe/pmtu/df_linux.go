//go:build linux

package pmtu

import (
	"errors"
	"syscall"
)

func setDontFragment(raw syscall.RawConn, isIPv6 bool) error {
	var setErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		if isIPv6 {
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER, syscall.IPV6_PMTUDISC_DO)
		} else {
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO)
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
