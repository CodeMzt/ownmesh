package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// UDSHTTPClient returns an HTTP client that dials the given Unix socket for
// every request (no TCP, no proxy environment, no redirects).
func UDSHTTPClient(socket string, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: timeout}
				return d.DialContext(ctx, "unix", socket)
			},
			MaxIdleConns:    0,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// HelperRequest is the JSON body sent by the HY2 auth helper to /auth/hy2.
type HelperRequest struct {
	Protocol string `json:"protocol"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// HelperResponse is the JSON body answered by /auth/hy2 and /auth/socks.
type HelperResponse struct {
	OK bool   `json:"ok"`
	ID string `json:"id,omitempty"`
}

// CallAuthSocket submits one credential to auth.sock and returns the device id
// only when the adapter answered HTTP 200 with ok=true and a non-empty id.
// Every other outcome is an error (fail closed).
func CallAuthSocket(ctx context.Context, client *http.Client, path, protocol, username, password string) (string, error) {
	body, err := json.Marshal(HelperRequest{Protocol: protocol, Username: username, Password: password})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("auth adapter unreachable")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return "", errors.New("auth adapter response unreadable")
	}
	if resp.StatusCode != http.StatusOK || len(data) > 4096 {
		return "", fmt.Errorf("auth adapter status %d", resp.StatusCode)
	}
	var out HelperResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return "", errors.New("auth adapter response malformed")
	}
	if !out.OK || !validUsername(out.ID) {
		return "", errors.New("denied")
	}
	return out.ID, nil
}

// RunHY2Helper is the Hysteria 2 command-authentication helper. Hysteria
// executes `auth.command addr auth tx` and treats exit code 0 + stdout as the
// authenticated client id; a non-zero exit rejects the client.
//
// Arguments containing credentials are never printed. stderr only receives
// generic error classes.
func RunHY2Helper(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(stderr, "hy2 auth helper: expected 3 arguments (addr auth tx)")
		return 2
	}
	auth := args[1]
	username, password, ok := ParseHY2AuthString(auth)
	if !ok {
		fmt.Fprintln(stderr, "hy2 auth helper: malformed auth payload")
		return 1
	}
	client := UDSHTTPClient(socket, 3*time.Second)
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	id, err := CallAuthSocket(cctx, client, "/auth/hy2", ProtocolHY2, username, password)
	if err != nil {
		fmt.Fprintf(stderr, "hy2 auth helper: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, id)
	return 0
}
