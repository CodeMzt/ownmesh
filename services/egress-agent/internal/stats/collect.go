package stats

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxStatsBody   = 4 << 20 // 4 MiB cap for proxy stats responses
	maxCounterKeys = 100000
)

// LoopbackHTTPClient returns an HTTP client for the loopback stats APIs:
// no proxy environment, no redirects, bounded response header timeout.
func LoopbackHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}).DialContext,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       15 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// HY2Poller polls Hysteria 2's trafficStats HTTP API
// (GET <url> with the raw secret in the Authorization header).
type HY2Poller struct {
	URL    string
	Secret string
	Client *http.Client
}

// NewHY2Poller builds a HY2Poller for a loopback trafficStats URL.
func NewHY2Poller(rawURL, secret string, timeout time.Duration) *HY2Poller {
	return &HY2Poller{URL: rawURL, Secret: secret, Client: LoopbackHTTPClient(timeout)}
}

// Poll fetches per-device counters from Hysteria trafficStats (/traffic).
func (p *HY2Poller) Poll(ctx context.Context) (map[string]ByteCounters, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("hy2 stats: build request: %w", err)
	}
	// Hysteria compares the Authorization header verbatim with its secret.
	req.Header.Set("Authorization", p.Secret)
	data, err := doLimited(p.Client, req)
	if err != nil {
		return nil, fmt.Errorf("hy2 stats: %w", err)
	}
	return ParseHY2Traffic(data)
}

// ParseHY2Traffic normalizes Hysteria app/v2.14.0 counters to the OwnMesh
// server perspective. In Hysteria core/server/copy.go and server.go, tx is
// traffic from the client to its destination, rx is traffic back to the client.
func ParseHY2Traffic(data []byte) (map[string]ByteCounters, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var raw map[string]struct {
		Tx json.Number `json:"tx"`
		Rx json.Number `json:"rx"`
	}
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse hy2 traffic: %w", err)
	}
	if raw == nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("parse hy2 traffic: expected one counter object")
	}
	if len(raw) > maxCounterKeys {
		return nil, fmt.Errorf("parse hy2 traffic: too many counters (%d)", len(raw))
	}
	out := make(map[string]ByteCounters, len(raw))
	for id, c := range raw {
		if id == "" {
			continue
		}
		tx, err := parseUint(c.Tx)
		if err != nil {
			return nil, fmt.Errorf("parse hy2 traffic: counter %q tx: %w", id, err)
		}
		rx, err := parseUint(c.Rx)
		if err != nil {
			return nil, fmt.Errorf("parse hy2 traffic: counter %q rx: %w", id, err)
		}
		// HY2 accounts by connection identity. Keep the wire counters per
		// canonical device even while two session generations overlap.
		device, suffix, tagged := strings.Cut(id, "~")
		if tagged {
			if n, err := strconv.ParseUint(suffix, 10, 63); err != nil || n == 0 || device == "" {
				return nil, errors.New("parse hy2 traffic: invalid session id")
			}
		}
		total := out[device]
		if rx > math.MaxUint64-total.Tx || tx > math.MaxUint64-total.Rx {
			return nil, errors.New("parse hy2 traffic: counter overflow")
		}
		out[device] = ByteCounters{Tx: total.Tx + rx, Rx: total.Rx + tx}
	}
	return out, nil
}

func parseUint(n json.Number) (uint64, error) {
	s := strings.TrimSpace(string(n))
	if s == "" {
		return 0, errors.New("missing counter")
	}
	// JSON numbers could be floats ("1e+06"); reject fractions.
	if v, err := strconv.ParseUint(s, 10, 64); err == nil {
		return v, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || f >= 1<<64 || math.Trunc(f) != f {
		return 0, fmt.Errorf("invalid unsigned value %q", s)
	}
	return uint64(f), nil
}

// GOSTPoller polls GOST's metrics service (HTTP Basic auth, Prometheus text).
type GOSTPoller struct {
	URL      string
	Username string
	Password string
	Client   *http.Client
}

// NewGOSTPoller builds a GOSTPoller for a loopback metrics URL.
func NewGOSTPoller(rawURL, username, password string, timeout time.Duration) *GOSTPoller {
	return &GOSTPoller{URL: rawURL, Username: username, Password: password, Client: LoopbackHTTPClient(timeout)}
}

// Poll fetches GOST Prometheus metrics and aggregates transfer counters by
// overlay client IP address.
func (p *GOSTPoller) Poll(ctx context.Context) (map[string]ByteCounters, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("gost stats: build request: %w", err)
	}
	req.SetBasicAuth(p.Username, p.Password)
	data, err := doLimited(p.Client, req)
	if err != nil {
		return nil, fmt.Errorf("gost stats: %w", err)
	}
	return ParseGOSTMetrics(data)
}

// Prometheus sample is one parsed exposition line.
type promSample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// ParseGOSTMetrics aggregates gost_service_transfer_output_bytes_total (tx =
// server->client) and gost_service_transfer_input_bytes_total (rx =
// client->server) by the client label's IP address (port stripped).
func ParseGOSTMetrics(data []byte) (map[string]ByteCounters, error) {
	samples, err := parsePromText(data)
	if err != nil {
		return nil, err
	}
	out := map[string]ByteCounters{}
	for _, s := range samples {
		if s.Name != "gost_service_transfer_output_bytes_total" && s.Name != "gost_service_transfer_input_bytes_total" {
			continue
		}
		if service := s.Labels["service"]; service != "" && service != "ownmesh-socks5" {
			continue
		}
		ip := normalizeClientLabel(s.Labels["client"])
		if ip == "" || s.Value < 0 || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		if s.Value >= 1<<64 || math.Trunc(s.Value) != s.Value {
			return nil, errors.New("gost metrics: invalid byte count")
		}
		c := out[ip]
		if s.Name == "gost_service_transfer_output_bytes_total" {
			c.Tx += uint64(s.Value) // server -> client
		} else {
			c.Rx += uint64(s.Value) // client -> server
		}
		out[ip] = c
	}
	return out, nil
}

// normalizeClientLabel converts a GOST "client" label ("1.2.3.4:5678",
// "[2001:db8::1]:443", "1.2.3.4") into a canonical IP string.
func normalizeClientLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return canonicalIP(ip)
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return canonicalIP(ip)
}

func canonicalIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// parsePromText parses a Prometheus text exposition subset: sample lines with
// optional labels, ignoring comments, blank lines and timestamps.
func parsePromText(data []byte) ([]promSample, error) {
	var out []promSample
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), maxStatsBody)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, ok, err := parsePromLine(line)
		if err != nil {
			return nil, fmt.Errorf("gost metrics line %d: %w", lineNo, err)
		}
		if ok {
			out = append(out, s)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("gost metrics: %w", err)
	}
	return out, nil
}

func parsePromLine(line string) (promSample, bool, error) {
	var s promSample
	// Metric name: [a-zA-Z_:][a-zA-Z0-9_:]*
	i := 0
	for i < len(line) && (isNameChar(line[i])) {
		i++
	}
	if i == 0 {
		return s, false, nil
	}
	s.Name = line[:i]
	rest := line[i:]
	if strings.HasPrefix(rest, "{") {
		labels, consumed, err := parsePromLabels(rest)
		if err != nil {
			return s, false, err
		}
		s.Labels = labels
		rest = rest[consumed:]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return s, false, errors.New("missing value")
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return s, false, errors.New("missing value")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	// Accept NaN/Inf tokens as skipped samples rather than failing the poll.
	if err != nil {
		if fields[0] == "NaN" || fields[0] == "+Inf" || fields[0] == "-Inf" {
			return s, false, nil
		}
		return s, false, fmt.Errorf("invalid value %q", fields[0])
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return s, false, nil
	}
	s.Value = v
	return s, true, nil
}

func isNameChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == ':'
}

func parsePromLabels(s string) (map[string]string, int, error) {
	labels := map[string]string{}
	if len(s) == 0 || s[0] != '{' {
		return nil, 0, errors.New("missing label brace")
	}
	i := 1
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			return nil, 0, errors.New("unterminated labels")
		}
		if s[i] == '}' {
			return labels, i + 1, nil
		}
		start := i
		for i < len(s) && (s[i] == '_' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9') {
			i++
		}
		name := s[start:i]
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			return nil, 0, fmt.Errorf("invalid label near %q", s[start:min(len(s), start+16)])
		}
		i++
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] != '"' {
			return nil, 0, fmt.Errorf("label %q value must be quoted", name)
		}
		i++
		var b strings.Builder
		for {
			if i >= len(s) {
				return nil, 0, errors.New("unterminated label value")
			}
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				next := s[i+1]
				switch next {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case '\\', '"':
					b.WriteByte(next)
				default:
					b.WriteByte(next)
				}
				i += 2
				continue
			}
			if c == '"' {
				i++
				break
			}
			b.WriteByte(c)
			i++
		}
		labels[name] = b.String()
	}
}

// Aggregate computes byte totals from counters.
func Aggregate(c Counters) (devices int, tx, rx uint64) {
	for _, v := range c.HY2 {
		devices++
		tx += v.Tx
		rx += v.Rx
	}
	for _, v := range c.Socks {
		devices++
		tx += v.Tx
		rx += v.Rx
	}
	return devices, tx, rx
}

// SortedKeys returns the sorted counter keys of a map (deterministic output).
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func doLimited(client *http.Client, req *http.Request) ([]byte, error) {
	if client == nil {
		return nil, errors.New("nil http client")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxStatsBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStatsBody {
		return nil, fmt.Errorf("response exceeds %d bytes", maxStatsBody)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return data, nil
}
