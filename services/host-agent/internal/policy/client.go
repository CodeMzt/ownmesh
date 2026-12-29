package policy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
)

type originTransport struct {
	*http.Transport
	origin *url.URL
}

func (t originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.origin.Scheme || req.URL.Host != t.origin.Host ||
		req.URL.User != nil || req.Host != req.URL.Host {
		return nil, errors.New("policy request outside internal origin")
	}
	return t.Transport.RoundTrip(req)
}

// NewOriginClient scopes the optional control node address to the policy
// origin. Only dialing changes. The URL, Host and TLS name remain intact.
func NewOriginClient(origin string, address *netip.Addr) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{} // No environment proxy, including for legacy DNS configs.
	if address != nil {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		target := net.JoinHostPort(address.String(), port)
		dialer := &net.Dialer{}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		}
	}
	return &http.Client{
		Transport:     originTransport{Transport: transport, origin: u},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
