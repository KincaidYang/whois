package whois

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/KincaidYang/whois/internal/netguard"
	"github.com/KincaidYang/whois/internal/serverlist"
)

// TestMain lets the mock WHOIS servers below run on loopback, which netguard
// refuses outside tests.
func TestMain(m *testing.M) {
	netguard.SetAllowPrivateForTesting(true)
	os.Exit(m.Run())
}

// Mock server for testing
func startMockWhoisServer(response string) (string, func()) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		// Read data from the client to ensure the connection is properly handled
		buf := make([]byte, 1024)
		_, err = conn.Read(buf)
		if err != nil {
			return
		}

		// Write the mock response
		_, _ = conn.Write([]byte(response))
	}()

	// Ensure the address is in the correct format
	addr := listener.Addr().String()
	return addr, func() { _ = listener.Close() }
}

func TestWhois(t *testing.T) {
	// Mock WHOIS server response
	mockResponse := "Mock WHOIS response for example.com"
	mockServerAddr, cleanup := startMockWhoisServer(mockResponse)
	defer cleanup()

	// Mock TLDToWhoisServer map
	serverlist.TLDToWhoisServer = map[string]string{
		"com": mockServerAddr,
	}

	// Test case
	domain := "example.com"
	tld := "com"

	result, err := Whois(context.Background(), domain, tld)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if result != mockResponse {
		t.Errorf("Expected response %q, got %q", mockResponse, result)
	}
}

func TestWhoisOversizeResponse(t *testing.T) {
	// A response just over the cap must be rejected, not truncated and returned.
	oversized := strings.Repeat("a", maxResponseSize+10)
	mockServerAddr, cleanup := startMockWhoisServer(oversized)
	defer cleanup()

	serverlist.TLDToWhoisServer = map[string]string{"com": mockServerAddr}

	_, err := Whois(context.Background(), "example.com", "com")
	if err == nil {
		t.Fatal("expected an error for oversized WHOIS response, got none")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected size-limit error, got %q", err.Error())
	}
}

// TestWhoisRespectsContextDeadlineAfterDial verifies a connection established
// but then never answered is abandoned once ctx's own (shorter) deadline
// passes, rather than always waiting out the full whoisTimeout (10s), which
// only DialContext honors on its own.
func TestWhoisRespectsContextDeadlineAfterDial(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()

	connCh := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		connCh <- conn
		// Consume the query but never write a response: the client must be
		// the one to give up, via ctx, not the server closing the connection.
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
	}()

	serverlist.TLDToWhoisServer = map[string]string{"com": listener.Addr().String()}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = Whois(ctx, "example.com", "com")
	elapsed := time.Since(start)

	if conn := <-connCh; conn != nil {
		defer func() { _ = conn.Close() }()
	}

	if err == nil {
		t.Fatal("expected a timeout error, got none")
	}
	// Generous upper bound: must return well before the 10s whoisTimeout,
	// not just eventually.
	if elapsed > 2*time.Second {
		t.Errorf("Whois took %v to respect ctx's 200ms deadline (whoisTimeout is 10s)", elapsed)
	}
}

func TestWhoisEmptyReply(t *testing.T) {
	for _, reply := range []string{"", "\r\n \r\n"} {
		addr, stop := startMockWhoisServer(reply)
		orig := serverlist.TLDToWhoisServer
		serverlist.TLDToWhoisServer = map[string]string{"test": addr}
		_, err := Whois(context.Background(), "example.test", "test")
		serverlist.TLDToWhoisServer = orig
		stop()
		if !errors.Is(err, ErrEmptyReply) {
			t.Errorf("reply %q: err = %v, want ErrEmptyReply", reply, err)
		}
	}
}

func TestWhoisUnknownTLD(t *testing.T) {
	// Mock TLDToWhoisServer map
	serverlist.TLDToWhoisServer = map[string]string{}

	// Test case
	domain := "example.xyz"
	tld := "xyz"

	_, err := Whois(context.Background(), domain, tld)
	if err == nil {
		t.Fatalf("Expected an error for unknown TLD, got none")
	}

	expectedError := "no Whois server known for TLD: xyz"
	if err.Error() != expectedError {
		t.Errorf("Expected error %q, got %q", expectedError, err.Error())
	}
}

// resolveTo makes every host name resolve to ips for the duration of the test.
func resolveTo(t *testing.T, ips ...[4]byte) {
	t.Helper()
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true},
				Questions: m.Questions,
			}
			if q.Type == dnsmessage.TypeA {
				for _, ip := range ips {
					reply.Answers = append(reply.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
						Body:   &dnsmessage.AResource{A: ip},
					})
				}
			}
			if b, err := reply.Pack(); err == nil {
				_, _ = dns.WriteTo(b, from)
			}
		}
	}()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", dns.LocalAddr().String())
	}}
	t.Cleanup(func() {
		net.DefaultResolver = orig
		_ = dns.Close()
	})
}

// TestWhoisReset covers a server that resets the connection: another of its
// addresses is asked, but only once, and only if nothing had been received.
func TestWhoisReset(t *testing.T) {
	one, two, three := [4]byte{127, 0, 0, 1}, [4]byte{127, 0, 0, 2}, [4]byte{127, 0, 0, 3}
	tests := []struct {
		name    string
		ips     [][4]byte
		resets  int    // how many connections are reset before one is answered
		partial string // sent before a reset
		want    string // empty: the reset is reported
		conns   int
	}{
		{"other address answers", [][4]byte{one, two}, 1, "", "record", 2},
		{"only one address", [][4]byte{one}, 1, "", "", 1},
		{"tries one other address only", [][4]byte{one, two, three}, 2, "", "", 2},
		{"reset in the middle of a reply", [][4]byte{one, two}, 1, "Domain", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var asked []string
			serve := func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				mu.Lock()
				asked = append(asked, conn.LocalAddr().String())
				reset := len(asked) <= tt.resets
				mu.Unlock()
				_, _ = conn.Read(make([]byte, 1024))
				if !reset {
					_, _ = conn.Write([]byte("record"))
					return
				}
				if tt.partial != "" {
					_, _ = conn.Write([]byte(tt.partial))
					// Let the client read it; a reset may discard it otherwise.
					time.Sleep(100 * time.Millisecond)
				}
				_ = conn.(*net.TCPConn).SetLinger(0)
			}

			port := "0"
			for _, ip := range tt.ips {
				l, err := net.Listen("tcp", net.JoinHostPort(net.IP(ip[:]).String(), port))
				if err != nil {
					t.Skipf("cannot listen on several loopback addresses: %v", err)
				}
				defer func() { _ = l.Close() }()
				_, port, _ = net.SplitHostPort(l.Addr().String())
				go func() {
					for {
						conn, err := l.Accept()
						if err != nil {
							return
						}
						go serve(conn)
					}
				}()
			}
			resolveTo(t, tt.ips...)
			orig := serverlist.TLDToWhoisServer
			serverlist.TLDToWhoisServer = map[string]string{"test": net.JoinHostPort("whois.nic.test", port)}
			defer func() { serverlist.TLDToWhoisServer = orig }()

			got, err := Whois(context.Background(), "example.test", "test")
			if got != tt.want {
				t.Errorf("reply = %q, want %q", got, tt.want)
			}
			if tt.want == "" && !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("err = %v, want ECONNRESET", err)
			}
			if tt.want != "" && err != nil {
				t.Errorf("err = %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(asked) != tt.conns || len(slices.Compact(slices.Sorted(slices.Values(asked)))) != tt.conns {
				t.Errorf("connected to %v, want %d different addresses", asked, tt.conns)
			}
		})
	}
}
