package whois

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"syscall"
	"time"

	"github.com/KincaidYang/whois/internal/metrics"
	"github.com/KincaidYang/whois/internal/netguard"
	"github.com/KincaidYang/whois/internal/serverlist"
)

const (
	whoisDefaultPort = "43"
	whoisTimeout     = 10 * time.Second
	// maxResponseSize caps how much we read from a WHOIS server to guard
	// against a misbehaving or malicious server exhausting memory. Real
	// replies are a few KiB. The cap has to leave room for what follows: JSON
	// encoding turns one byte into up to six (control characters, "<"), and
	// the encoded result is copied again on its way to the client.
	maxResponseSize = 256 << 10 // 256 KiB
)

// ErrEmptyReply is returned when a WHOIS server closes the connection without
// sending anything but white space.
var ErrEmptyReply = errors.New("empty WHOIS reply")

// Whois function is used to query the WHOIS information for a given domain.
func Whois(ctx context.Context, domain, tld string) (result string, err error) {
	start := time.Now()
	defer func() {
		metrics.UpstreamDuration.WithLabelValues("whois", tld).Observe(time.Since(start).Seconds())
	}()
	whoisServer, ok := serverlist.TLDToWhoisServer[tld]
	if !ok {
		return "", fmt.Errorf("no Whois server known for TLD: %s", tld)
	}

	slog.DebugContext(ctx, "querying WHOIS", "domain", domain, "tld", tld, "server", whoisServer)

	// Check if the server address already includes a port
	if _, _, err := net.SplitHostPort(whoisServer); err != nil {
		whoisServer = net.JoinHostPort(whoisServer, whoisDefaultPort)
	}

	body, addr, err := exchange(ctx, whoisServer, domain, "")
	if addr != "" && len(body) == 0 && errors.Is(err, syscall.ECONNRESET) {
		// One broken node behind a server name (seen with .hk) would otherwise
		// fail every query that lands on it. Ask one other address, once; if
		// none can be reached, the reset stays the error to report.
		slog.DebugContext(ctx, "WHOIS connection reset, trying another address", "tld", tld, "server", whoisServer, "address", addr)
		if body2, addr2, err2 := exchange(ctx, whoisServer, domain, addr); addr2 != "" {
			body, err = body2, err2
		}
	}
	if err != nil {
		return "", err
	}
	if len(body) > maxResponseSize {
		return "", fmt.Errorf("WHOIS response from %s exceeds %d bytes", whoisServer, maxResponseSize)
	}

	// Some servers accept the query and close without a word when they are
	// refusing or overloaded. That is a failed query, not a record.
	if len(bytes.TrimSpace(body)) == 0 {
		return "", ErrEmptyReply
	}

	return string(body), nil
}

// errSkipAddress makes the dialer move on to the server's next address.
var errSkipAddress = errors.New("address already tried")

// exchange sends one query to server and reads the reply. It does not connect
// to the address skip ("ip:port") if that is set. addr is the address it
// connected to, empty if it could not connect to any.
func exchange(ctx context.Context, server, query, skip string) (body []byte, addr string, err error) {
	d := net.Dialer{Timeout: whoisTimeout, Control: func(network, address string, c syscall.RawConn) error {
		if address == skip {
			return errSkipAddress
		}
		return netguard.Control(network, address, c)
	}}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = conn.Close() }()
	addr = conn.RemoteAddr().String()

	// Set read/write deadline: whoisTimeout from now, or ctx's own deadline if
	// that comes first. DialContext only honors ctx during the dial above;
	// without this, a connection established just before ctx's deadline
	// could still read for another full whoisTimeout past it.
	deadline := time.Now().Add(whoisTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, addr, err
	}

	if _, err := conn.Write([]byte(query + "\r\n")); err != nil {
		return nil, addr, err
	}

	// Read one byte past the limit so an oversized response is detected and
	// rejected rather than silently truncated and cached as if complete.
	body, err = io.ReadAll(io.LimitReader(conn, maxResponseSize+1))
	return body, addr, err
}
