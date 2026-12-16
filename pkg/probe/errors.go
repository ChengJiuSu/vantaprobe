package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// ClassifyTCPDialError maps low-level TCP dial/connect errors to canonical ErrorCodes.
func ClassifyTCPDialError(err error) model.ErrorCode {
	if err == nil {
		return model.ErrNone
	}
	if isTimeoutErr(err) {
		return model.ErrTCPTimeout
	}
	if isConnResetErr(err) {
		return model.ErrTCPRST
	}
	if isConnRefusedErr(err) {
		return model.ErrTCPConnRefused
	}
	if isUnreachableErr(err) {
		return model.ErrTCPNetUnreachable
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return model.ErrDNSNXDomain
		}
		if dnsErr.Timeout() {
			return model.ErrDNSTimeout
		}
		return model.ErrDNSFailed
	}
	return model.ErrTCPFailed
}

// ClassifyTLSError maps TLS handshake errors into DPI/cert/timeout ErrorCodes.
func ClassifyTLSError(err error) model.ErrorCode {
	if err == nil {
		return model.ErrNone
	}
	if isTimeoutErr(err) {
		return model.ErrTLSHandshakeTimeout
	}
	if isConnResetErr(err) {
		return model.ErrTLSHandshakeRST
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return model.ErrTLSHandshakeEOF
	}
	var (
		unkAuth x509.UnknownAuthorityError
		hostErr x509.HostnameError
		certInv x509.CertificateInvalidError
		sysRoot x509.SystemRootsError
	)
	if errors.As(err, &unkAuth) || errors.As(err, &hostErr) || errors.As(err, &certInv) || errors.As(err, &sysRoot) {
		return model.ErrTLSCertInvalid
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "certificate") || strings.Contains(msg, "x509") || strings.Contains(msg, "spki") {
		return model.ErrTLSCertInvalid
	}
	if strings.Contains(msg, "eof") {
		return model.ErrTLSHandshakeEOF
	}
	return model.ErrTLSFailed
}

// ClassifyDNSError maps DNS lookup errors into canonical DNS ErrorCodes.
func ClassifyDNSError(err error) model.ErrorCode {
	if err == nil {
		return model.ErrNone
	}
	if isTimeoutErr(err) {
		return model.ErrDNSTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return model.ErrDNSNXDomain
		}
		if dnsErr.Timeout() {
			return model.ErrDNSTimeout
		}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "no such host") || strings.Contains(msg, "nxdomain") {
		return model.ErrDNSNXDomain
	}
	if strings.Contains(msg, "servfail") || strings.Contains(msg, "refused") {
		return model.ErrDNSServFail
	}
	return model.ErrDNSFailed
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline exceeded")
}

func isConnResetErr(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "forcibly closed by the remote host") ||
		strings.Contains(msg, "broken pipe")
}

func isConnRefusedErr(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "actively refused")
}

func isUnreachableErr(err error) bool {
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "unreachable")
}
