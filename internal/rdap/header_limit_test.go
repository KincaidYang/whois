package rdap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KincaidYang/whois/internal/config"
)

// TestDoRDAPRequestHeaderLimit checks the header cap of the direct transport
// over both protocols it speaks: headers within it pass, larger ones fail the
// request.
func TestDoRDAPRequestHeaderLimit(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			var headerSize int
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Proto != proto {
					t.Errorf("request came over %s, want %s", r.Proto, proto)
				}
				w.Header().Set("X-Padding", strings.Repeat("a", headerSize))
				_, _ = w.Write([]byte("{}"))
			}))
			srv.EnableHTTP2 = proto == "HTTP/2.0"
			srv.StartTLS()
			defer srv.Close()

			transport := config.HttpClient.Transport.(*http.Transport).Clone()
			transport.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			transport.TLSClientConfig.NextProtos = nil
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: config.HttpClient.Timeout}

			headerSize = config.MaxResponseHeaderBytes / 2
			if _, err := doRDAPRequest(context.Background(), client, srv.URL); err != nil {
				t.Fatalf("headers within the limit: %v", err)
			}
			headerSize = config.MaxResponseHeaderBytes + 1024
			if _, err := doRDAPRequest(context.Background(), client, srv.URL); err == nil {
				t.Fatal("headers over the limit were accepted")
			}
		})
	}
}
