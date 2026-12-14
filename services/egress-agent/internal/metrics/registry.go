// Package metrics implements egress-ctl's in-process metrics registry and the
// adopted-overlay-only HTTPS server exposing GET /metrics (Prometheus text),
// GET /traffic (JSON sampler for the control-plane collector) and
// GET /healthz.
package metrics

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/stats"
)

// TLSInfo is the state snapshot rendered into TLS metrics.
type TLSInfo struct {
	HY2Pin          string
	HY2NotAfter     time.Time
	MetricsPin      string
	MetricsNotAfter time.Time
	StagedHY2Pin    string
	PendingRetire   int
}

// StateProvider supplies dynamic state for metric rendering. All methods must
// be safe for concurrent use.
type StateProvider interface {
	RegistrationPhase() (phase string, active bool)
	TLSInfo() TLSInfo
	TrafficPacket(now time.Time) (stats.Packet, error)
}

// Registry collects counters and renders Prometheus text exposition.
type Registry struct {
	mu      sync.Mutex
	Start   time.Time
	Version string
	Now     func() time.Time
	State   StateProvider
	Aux     *stats.AuxStore
	// StaleAfter is the freshness bound for sampler stats.
	StaleAfter time.Duration

	authTotals    map[string]uint64 // key "protocol|outcome"
	authDurSum    map[string]float64
	authDurCount  map[string]uint64
	regAttempts   map[string]uint64
	tlsRenewals   map[string]uint64
	pollOutcomes  map[string]uint64
	auxPushes     map[string]uint64

	// Goroutines overrides runtime.NumGoroutine in tests when set.
	Goroutines func() int
}

func (r *Registry) goroutines() int {
	if r.Goroutines != nil {
		return r.Goroutines()
	}
	return runtime.NumGoroutine()
}

// NewRegistry returns an initialised registry.
func NewRegistry(version string, now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	r := &Registry{
		Start:        now(),
		Version:      version,
		Now:          now,
		StaleAfter:   8 * time.Second,
		authTotals:   map[string]uint64{},
		authDurSum:   map[string]float64{},
		authDurCount: map[string]uint64{},
		regAttempts:  map[string]uint64{},
		tlsRenewals:  map[string]uint64{},
		pollOutcomes: map[string]uint64{},
		auxPushes:    map[string]uint64{},
	}
	return r
}

var (
	authProtocols = []string{"hy2", "socks"}
	authOutcomes  = []string{"allowed", "denied", "error", "bad_request"}
)

// AuthAttempt implements authserver.Observer.
func (r *Registry) AuthAttempt(protocol, outcome string, latency time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authTotals[protocol+"|"+outcome]++
	r.authDurSum[protocol] += latency.Seconds()
	r.authDurCount[protocol]++
}

// RegistrationAttempt records a registration attempt outcome.
func (r *Registry) RegistrationAttempt(outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regAttempts[outcome]++
}

// TLSRenewal records a renewal attempt outcome.
func (r *Registry) TLSRenewal(outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tlsRenewals[outcome]++
}

// StatsPoll records a sampler poll outcome per protocol.
func (r *Registry) StatsPoll(protocol, outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pollOutcomes[protocol+"|"+outcome]++
}

// AuxPush records accepted auxiliary push samples.
func (r *Registry) AuxPush(protocol string, n int) {
	if n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auxPushes[protocol] += uint64(n)
}

type promWriter struct {
	b strings.Builder
}

func (p *promWriter) metric(name, help, typ string) {
	fmt.Fprintf(&p.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func (p *promWriter) sample(name string, labels [][2]string, value string) {
	p.b.WriteString(name)
	if len(labels) > 0 {
		p.b.WriteByte('{')
		for i, kv := range labels {
			if i > 0 {
				p.b.WriteByte(',')
			}
			fmt.Fprintf(&p.b, "%s=%q", kv[0], escapeLabel(kv[1]))
		}
		p.b.WriteByte('}')
	}
	p.b.WriteByte(' ')
	p.b.WriteString(value)
	p.b.WriteByte('\n')
}

// escapeLabel returns the value unchanged: %q in sample() applies Go string
// escaping, which is compatible with Prometheus label escaping (\\, \", \n).
func escapeLabel(v string) string { return v }

func fmtFloat(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

// Render produces the deterministic Prometheus text exposition.
func (r *Registry) Render() string {
	now := r.Now()
	r.mu.Lock()
	start := r.Start
	version := r.Version
	authTotals := cloneU64(r.authTotals)
	authDurSum := cloneF64(r.authDurSum)
	authDurCount := cloneU64(r.authDurCount)
	regAttempts := cloneU64(r.regAttempts)
	tlsRenewals := cloneU64(r.tlsRenewals)
	pollOutcomes := cloneU64(r.pollOutcomes)
	auxPushes := cloneU64(r.auxPushes)
	r.mu.Unlock()

	var p promWriter

	// Uptime/build info.
	p.metric("ownmesh_egress_uptime_seconds", "Process uptime in seconds.", "gauge")
	p.sample("ownmesh_egress_uptime_seconds", nil, fmtFloat(now.Sub(start).Seconds()))
	p.metric("ownmesh_egress_build_info", "Build information (always 1).", "gauge")
	p.sample("ownmesh_egress_build_info", [][2]string{{"service", "egress-ctl"}, {"version", version}}, "1")

	// Auth counters.
	p.metric("ownmesh_egress_auth_requests_total", "Proxy credential checks by protocol and outcome.", "counter")
	for _, proto := range authProtocols {
		for _, outcome := range authOutcomes {
			p.sample("ownmesh_egress_auth_requests_total",
				[][2]string{{"protocol", proto}, {"outcome", outcome}},
				strconv.FormatUint(authTotals[proto+"|"+outcome], 10))
		}
	}
	p.metric("ownmesh_egress_auth_request_duration_seconds_sum", "Total time spent in proxy credential checks.", "counter")
	p.metric("ownmesh_egress_auth_request_duration_seconds_count", "Number of proxy credential checks.", "counter")
	for _, proto := range authProtocols {
		p.sample("ownmesh_egress_auth_request_duration_seconds_sum", [][2]string{{"protocol", proto}}, fmtFloat(authDurSum[proto]))
		p.sample("ownmesh_egress_auth_request_duration_seconds_count", [][2]string{{"protocol", proto}}, strconv.FormatUint(authDurCount[proto], 10))
	}

	// Registration phase and attempts.
	p.metric("ownmesh_egress_registration_phase", "Local registration phase (one series equals 1).", "gauge")
	phase := "pending"
	active := false
	var tlsInfo TLSInfo
	var packet *stats.Packet
	if r.State != nil {
		phase, active = r.State.RegistrationPhase()
		tlsInfo = r.State.TLSInfo()
		if pkt, err := r.State.TrafficPacket(now); err == nil {
			packet = &pkt
		}
	}
	if phase != "pending" && phase != "registered" && phase != "failed" {
		phase = "pending"
	}
	for _, ph := range []string{"pending", "registered", "failed"} {
		v := "0"
		if ph == phase {
			v = "1"
		}
		p.sample("ownmesh_egress_registration_phase", [][2]string{{"phase", ph}}, v)
	}
	p.metric("ownmesh_egress_registration_active", "1 when registration completed and pins are staged.", "gauge")
	if active {
		p.sample("ownmesh_egress_registration_active", nil, "1")
	} else {
		p.sample("ownmesh_egress_registration_active", nil, "0")
	}
	p.metric("ownmesh_egress_registration_attempts_total", "Registration attempts by outcome.", "counter")
	for _, outcome := range []string{"success", "failure"} {
		p.sample("ownmesh_egress_registration_attempts_total", [][2]string{{"outcome", outcome}}, strconv.FormatUint(regAttempts[outcome], 10))
	}

	// Proxy stats aggregates from the sampler (and optional auxiliary store).
	p.metric("ownmesh_egress_proxy_stats_polls_total", "Stats sampler poll outcomes.", "counter")
	for _, proto := range []string{"hy2", "socks"} {
		for _, outcome := range []string{"success", "failure"} {
			p.sample("ownmesh_egress_proxy_stats_polls_total",
				[][2]string{{"protocol", proto}, {"outcome", outcome}},
				strconv.FormatUint(pollOutcomes[proto+"|"+outcome], 10))
		}
	}
	p.metric("ownmesh_egress_proxy_stats_stale", "1 when no fresh proxy stats sample is available for the protocol.", "gauge")
	p.metric("ownmesh_egress_proxy_tx_bytes", "Latest cumulative server-to-client bytes by protocol.", "gauge")
	p.metric("ownmesh_egress_proxy_rx_bytes", "Latest cumulative client-to-server bytes by protocol.", "gauge")
	p.metric("ownmesh_egress_proxy_counters", "Number of distinct counters reported for the protocol.", "gauge")
	if r.Aux != nil {
		p.metric("ownmesh_egress_proxy_stats_aux_pushes_total", "Accepted auxiliary proxy-stats.sock samples.", "counter")
		p.sample("ownmesh_egress_proxy_stats_aux_pushes_total", [][2]string{{"protocol", "hy2"}}, strconv.FormatUint(auxPushes["hy2"], 10))
		p.sample("ownmesh_egress_proxy_stats_aux_pushes_total", [][2]string{{"protocol", "socks"}}, strconv.FormatUint(auxPushes["socks"], 10))
	}
	for _, proto := range []string{"hy2", "socks"} {
		var ctr map[string]stats.ByteCounters
		fresh := false
		if packet != nil {
			fresh = now.Unix()-packet.At <= int64(r.StaleAfter/time.Second)
			if proto == "hy2" {
				ctr = packet.Counters.HY2
			} else {
				ctr = packet.Counters.Socks
			}
		}
		var tx, rx uint64
		for _, v := range ctr {
			tx += v.Tx
			rx += v.Rx
		}
		stale := "1"
		if fresh {
			stale = "0"
		}
		p.sample("ownmesh_egress_proxy_stats_stale", [][2]string{{"protocol", proto}}, stale)
		p.sample("ownmesh_egress_proxy_tx_bytes", [][2]string{{"protocol", proto}}, strconv.FormatUint(tx, 10))
		p.sample("ownmesh_egress_proxy_rx_bytes", [][2]string{{"protocol", proto}}, strconv.FormatUint(rx, 10))
		p.sample("ownmesh_egress_proxy_counters", [][2]string{{"protocol", proto}}, strconv.Itoa(len(ctr)))
	}

	// TLS pin status.
	p.metric("ownmesh_egress_tls_spki_info", "Active public SPKI pin (base64url SHA-256) per pair.", "gauge")
	for _, pair := range []struct {
		name string
		pin  string
		nfa  time.Time
	}{{"hy2", tlsInfo.HY2Pin, tlsInfo.HY2NotAfter}, {"metrics", tlsInfo.MetricsPin, tlsInfo.MetricsNotAfter}} {
		pin := pair.pin
		if pin == "" {
			pin = "none"
		}
		p.sample("ownmesh_egress_tls_spki_info", [][2]string{{"pair", pair.name}, {"spki_sha256", pin}}, "1")
	}
	p.metric("ownmesh_egress_tls_cert_not_after_timestamp_seconds", "Certificate NotAfter as unix seconds.", "gauge")
	for _, pair := range []struct {
		name string
		nfa  time.Time
	}{{"hy2", tlsInfo.HY2NotAfter}, {"metrics", tlsInfo.MetricsNotAfter}} {
		v := "0"
		if !pair.nfa.IsZero() {
			v = strconv.FormatInt(pair.nfa.Unix(), 10)
		}
		p.sample("ownmesh_egress_tls_cert_not_after_timestamp_seconds", [][2]string{{"pair", pair.name}}, v)
	}
	p.metric("ownmesh_egress_tls_staged_pin", "1 when a new HY2 pin is staged and awaiting drain/reload.", "gauge")
	staged := "0"
	if tlsInfo.StagedHY2Pin != "" {
		staged = "1"
	}
	p.sample("ownmesh_egress_tls_staged_pin", [][2]string{{"pair", "hy2"}}, staged)
	p.metric("ownmesh_egress_tls_pending_retire_pins", "Old pins still awaiting retirement at control.", "gauge")
	p.sample("ownmesh_egress_tls_pending_retire_pins", nil, strconv.Itoa(tlsInfo.PendingRetire))
	p.metric("ownmesh_egress_tls_renewals_total", "TLS renewal attempts by outcome.", "counter")
	for _, outcome := range []string{"success", "failure"} {
		p.sample("ownmesh_egress_tls_renewals_total", [][2]string{{"outcome", outcome}}, strconv.FormatUint(tlsRenewals[outcome], 10))
	}

	// Process metrics.
	p.metric("ownmesh_egress_goroutines", "Number of goroutines.", "gauge")
	p.sample("ownmesh_egress_goroutines", nil, strconv.Itoa(r.goroutines()))

	return p.b.String()
}

func cloneU64(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneF64(m map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// SortedKeys returns the sorted keys of a string map (helper for callers).
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
