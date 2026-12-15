package handlers

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"syscall"
	"testing"

	"github.com/KincaidYang/whois/internal/netguard"
	"github.com/KincaidYang/whois/internal/rdap"
	"github.com/KincaidYang/whois/internal/utils"
	"github.com/KincaidYang/whois/internal/whois"
)

func TestUpstreamErrorReason(t *testing.T) {
	viaHTTP := func(err error) error { return &url.Error{Op: "Get", URL: "https://rdap.example/", Err: err} }
	dial := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"success", nil, ""},
		{"RDAP not found", utils.ErrResourceNotFound, ""},
		{"WHOIS not found", utils.ErrDomainNotFound, ""},
		{"429", &utils.UpstreamRateLimitedError{}, "rate_limited"},
		{"403", utils.ErrQueryDenied, "denied"},
		{"flight deadline", viaHTTP(context.DeadlineExceeded), "timeout"},
		{"socket timeout", dial(os.ErrDeadlineExceeded), "timeout"},
		{"DNS timeout", dial(&net.DNSError{IsTimeout: true}), "timeout"},
		{"connection refused", dial(os.NewSyscallError("connect", syscall.ECONNREFUSED)), "connect"},
		{"no such host", dial(&net.DNSError{IsNotFound: true}), "connect"},
		{"certificate", viaHTTP(x509.HostnameError{Certificate: &x509.Certificate{}, Host: "rdap.example"}), "connect"},
		{"refused address", dial(netguard.ErrBlockedAddress), "connect"},
		{"cut off body", io.ErrUnexpectedEOF, "connect"},
		{"other status", errors.New("unexpected status code: 502"), "bad_response"},
		{"not JSON", json.Unmarshal([]byte("<html>"), &struct{}{}), "bad_response"},
		{"truncated JSON", json.Unmarshal([]byte("{"), &struct{}{}), "bad_response"},
		{"wrong RDAP object", fmt.Errorf("%w: x", rdap.ErrInvalidResponse), "bad_response"},
		{"unreadable WHOIS text", fmt.Errorf("%w: x", whois.ErrUnrecognizedResponse), "bad_response"},
	}
	for _, tt := range tests {
		if got := upstreamErrorReason(tt.err); got != tt.want {
			t.Errorf("%s: reason = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestServerHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://rdap.example/v1/":   "rdap.example",
		"https://rdap.example:8443/": "rdap.example:8443",
		"whois.nic.example":          "whois.nic.example",
		"whois.nic.example:4343":     "whois.nic.example:4343",
		"192.0.2.1:43":               "192.0.2.1:43",
	} {
		if got := serverHost(in); got != want {
			t.Errorf("serverHost(%q) = %q, want %q", in, got, want)
		}
	}
}
