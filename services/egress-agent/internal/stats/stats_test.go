package stats

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseHY2Traffic(t *testing.T) {
	data := []byte(`{"dev-1":{"tx":100,"rx":40},"dev-2":{"tx":0,"rx":0},"dev-3":{"tx":1e3,"rx":2}}`)
	got, err := ParseHY2Traffic(data)
	if err != nil {
		t.Fatal(err)
	}
	if got["dev-1"] != (ByteCounters{Tx: 40, Rx: 100}) || got["dev-3"] != (ByteCounters{Tx: 2, Rx: 1000}) {
		t.Fatalf("unexpected counters: %+v", got)
	}
	if _, err := ParseHY2Traffic([]byte(`{"dev-1":{"tx":-5,"rx":1}}`)); err == nil {
		t.Fatal("negative counter must fail")
	}
	if _, err := ParseHY2Traffic([]byte(`not json`)); err == nil {
		t.Fatal("malformed JSON must fail")
	}
}

func TestInvalidHY2CountersDoNotResetBaseline(t *testing.T) {
	for _, data := range []string{"null", "{} {}", `{"a":{"tx":1}}`, `{"a":{"tx":1.25,"rx":1}}`, `{"a":{"tx":1,"rx":18446744073709551616}}`} {
		if _, err := ParseHY2Traffic([]byte(data)); err == nil {
			t.Errorf("accepted invalid sample %s", data)
		}
	}
}

func TestHY2PollerAuthHeaderAndBody(t *testing.T) {
	const secret = "stats-secret-0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/traffic" || r.Header.Get("Authorization") != secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"dev-a":{"tx":11,"rx":22}}`))
	}))
	defer srv.Close()
	p := NewHY2Poller(srv.URL+"/traffic", secret, time.Second)
	ctr, err := p.Poll(context.Background())
	if err != nil || ctr["dev-a"].Up() != 11 || ctr["dev-a"].Down() != 22 {
		t.Fatalf("poll failed: %+v err=%v", ctr, err)
	}
	bad := NewHY2Poller(srv.URL+"/traffic", "wrong-secret", time.Second)
	if _, err := bad.Poll(context.Background()); err == nil {
		t.Fatal("wrong stats secret must fail")
	}
}

func TestParseGOSTMetricsAggregatesByClientIP(t *testing.T) {
	text := `# HELP gost_service_transfer_output_bytes_total output
# TYPE gost_service_transfer_output_bytes_total counter
gost_service_transfer_output_bytes_total{client="100.64.0.9:41000",service="ownmesh-socks5"} 150
gost_service_transfer_input_bytes_total{client="100.64.0.9:41000",service="ownmesh-socks5"} 50
gost_service_transfer_output_bytes_total{client="100.64.0.9:41001",service="ownmesh-socks5"} 25
gost_service_transfer_input_bytes_total{client="[fd7a:115c:a1e0::9]:5555",service="ownmesh-socks5"} 7
gost_service_requests_total{client="100.64.0.9:41000",service="ownmesh-socks5"} 3
gost_service_transfer_input_bytes_total{client="100.64.0.9",service="unrelated"} 12345
gost_service_transfer_output_bytes_total{service="no-client"} 99
gost_services{service="ownmesh-socks5"} 1
`
	got, err := ParseGOSTMetrics([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got["100.64.0.9"] != (ByteCounters{Tx: 175, Rx: 50}) {
		t.Fatalf("ipv4 aggregation wrong: %+v", got["100.64.0.9"])
	}
	if got["fd7a:115c:a1e0::9"] != (ByteCounters{Tx: 0, Rx: 7}) {
		t.Fatalf("ipv6 aggregation wrong: %+v", got["fd7a:115c:a1e0::9"])
	}
	if len(got) != 2 {
		t.Fatalf("unexpected keys: %+v", got)
	}
	// Escaped label values and NaN/Inf tokens must not break parsing.
	text2 := "metric_total{client=\"100.64.0.1:1\",note=\"a\\\"b\"} 5\n" +
		"gost_service_transfer_input_bytes_total{client=\"100.64.0.1:1\"} NaN\n"
	got2, err := ParseGOSTMetrics([]byte(text2))
	if err != nil || len(got2) != 0 {
		t.Fatalf("expected empty result without error, got %+v err=%v", got2, err)
	}
	if _, err := ParseGOSTMetrics([]byte("gost_service_transfer_input_bytes_total{client=\"1.2.3.4:1\"} abc\n")); err == nil {
		t.Fatal("malformed numeric value must fail the poll")
	}
}

func TestGOSTPollerBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "ownmesh" || p != "gost-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`gost_service_transfer_output_bytes_total{client="100.64.0.5:9000"} 42`))
	}))
	defer srv.Close()
	p := NewGOSTPoller(srv.URL+"/metrics", "ownmesh", "gost-secret", time.Second)
	ctr, err := p.Poll(context.Background())
	if err != nil || ctr["100.64.0.5"].Tx != 42 {
		t.Fatalf("gost poll failed: %+v err=%v", ctr, err)
	}
	if _, err := NewGOSTPoller(srv.URL+"/metrics", "ownmesh", "bad", time.Second).Poll(context.Background()); err == nil {
		t.Fatal("wrong GOST password must fail")
	}
}

type samplerHarness struct {
	now       time.Time
	clock     float64
	hy2Tx     uint64
	hy2Rx     uint64
	socksTx   uint64
	socksRx   uint64
	failHY2   bool
	failSocks bool
}

func newTestSampler(t *testing.T, h *samplerHarness) *Sampler {
	t.Helper()
	h.now = time.Unix(1765000000, 0) // even second
	s, err := NewSampler(SamplerConfig{
		Interval: 2 * time.Second, RingSize: 3, Generation: "gen-test",
		Now:  func() time.Time { return h.now },
		Mono: func() time.Duration { return time.Duration(h.clock * float64(time.Second)) },
		Sources: []Source{
			{Protocol: ProtoHY2, Poll: func(context.Context) (map[string]ByteCounters, error) {
				if h.failHY2 {
					return nil, errors.New("hy2 stats unavailable")
				}
				return map[string]ByteCounters{"dev-1": {Tx: h.hy2Tx, Rx: h.hy2Rx}}, nil
			}},
			{Protocol: ProtoSocks, Poll: func(context.Context) (map[string]ByteCounters, error) {
				if h.failSocks {
					return nil, errors.New("gost metrics unavailable")
				}
				return map[string]ByteCounters{"100.64.0.9": {Tx: h.socksTx, Rx: h.socksRx}}, nil
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSamplerRingPacketAndEarlier(t *testing.T) {
	h := &samplerHarness{}
	s := newTestSampler(t, h)
	if _, err := s.Packet(h.now); !errors.Is(err, ErrNoSamples) {
		t.Fatalf("expected ErrNoSamples, got %v", err)
	}
	for i := 1; i <= 4; i++ {
		h.hy2Tx += 10
		h.hy2Rx += 5
		h.socksTx += 3
		h.socksRx += 1
		h.clock += 2
		if _, err := s.SampleOnce(context.Background()); err != nil {
			t.Fatalf("tick %d: %v", i, err)
		}
		h.now = h.now.Add(2 * time.Second)
	}
	// RingSize=3: samples at t0+2, t0+4, t0+6 (the t0 sample was dropped).
	pkt, err := s.Packet(h.now)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.At != 1765000006 || pkt.Generation != "gen-test" || pkt.Clock != 8.0 {
		t.Fatalf("unexpected top-level sample: %+v", pkt)
	}
	if pkt.Counters.HY2["dev-1"].Tx != 40 || pkt.Counters.Socks["100.64.0.9"].Tx != 12 {
		t.Fatalf("unexpected counters: %+v", pkt.Counters)
	}
	if len(pkt.Earlier) != 2 || pkt.Earlier[0].At != 1765000002 || pkt.Earlier[1].At != 1765000004 {
		t.Fatalf("earlier must contain the two preceding samples ascending: %+v", pkt.Earlier)
	}
	// RingSize=3 keeps ticks 2,3,4: earlier = tick2 (tx=20) and tick3 (tx=30).
	if pkt.Earlier[0].Counters.HY2["dev-1"].Tx != 20 || pkt.Earlier[1].Counters.HY2["dev-1"].Tx != 30 {
		t.Fatalf("earlier counters wrong: %+v", pkt.Earlier)
	}
	if pkt.Cycle.Start <= 0 || pkt.Cycle.End <= pkt.Cycle.Start {
		t.Fatalf("cycle not populated: %+v", pkt.Cycle)
	}
	// JSON shape required by design 03 §5.2.
	raw, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"at", "generation", "counters", "clock", "cycle", "earlier"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("traffic packet JSON missing %q: %s", key, raw)
		}
	}
	// Fresh/Health.
	if !s.Fresh(h.now.Add(-1*time.Second), 8*time.Second) {
		t.Fatal("latest sample should be fresh")
	}
	if s.Fresh(h.now.Add(20*time.Second), 8*time.Second) {
		t.Fatal("sample should be stale 20s later")
	}
	if ok, _, _ := s.Health(); !ok {
		t.Fatal("sampler should be healthy")
	}
}

func TestSamplerPartialFailureKeepsGap(t *testing.T) {
	h := &samplerHarness{}
	s := newTestSampler(t, h)
	if _, err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Packet(h.now)
	h.now = h.now.Add(2 * time.Second)
	h.clock += 2
	h.failSocks = true
	h.hy2Tx += 50
	if _, err := s.SampleOnce(context.Background()); err == nil {
		t.Fatal("partial source failure must fail the tick")
	}
	after, _ := s.Packet(h.now)
	if after.At != before.At || len(after.Earlier) != 0 {
		t.Fatalf("failed tick must not append a sample: before=%+v after=%+v", before, after)
	}
	if ok, _, _ := s.Health(); ok {
		t.Fatal("sampler should report unhealthy after failed poll")
	}
	// Recovery appends a fresh sample.
	h.failSocks = false
	if _, err := s.SampleOnce(context.Background()); err != nil {
		t.Fatalf("recovery tick failed: %v", err)
	}
	rec, _ := s.Packet(h.now)
	if rec.At != 1765000002 || rec.Counters.HY2["dev-1"].Tx != 50 {
		t.Fatalf("unexpected recovered sample: %+v", rec)
	}
	if ok, _, _ := s.Health(); !ok {
		t.Fatal("sampler should recover")
	}
}

func TestSamplerSameBucketReplaces(t *testing.T) {
	h := &samplerHarness{}
	s := newTestSampler(t, h)
	if _, err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.clock += 1
	h.hy2Tx = 77
	if _, err := s.SampleOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	pkt, _ := s.Packet(h.now)
	if len(pkt.Earlier) != 0 || pkt.Counters.HY2["dev-1"].Tx != 77 {
		t.Fatalf("same-bucket tick must replace, not duplicate: %+v", pkt)
	}
}

func TestGenerationFor(t *testing.T) {
	g1 := GenerationFor("boot-1", "secret-a", "secret-b")
	g1b := GenerationFor("boot-1", "secret-a", "secret-b")
	g2 := GenerationFor("boot-1", "secret-a", "secret-c")
	g3 := GenerationFor("boot-2", "secret-a", "secret-b")
	if g1 != g1b || g1 == g2 || g1 == g3 {
		t.Fatalf("generation derivation wrong: %s %s %s %s", g1, g1b, g2, g3)
	}
	if strings.Contains(g1, "secret-a") || len(g1) != 32 {
		t.Fatalf("generation must be a fixed-length digest: %q", g1)
	}
}

func TestAuxPushWireProtocol(t *testing.T) {
	store := NewAuxStore()
	line1, err := EncodePushMessage(PushMessage{
		Type: "stats", Protocol: ProtoHY2,
		Sample: &Sample{At: 100, Clock: 1.5, Generation: "g", Counters: Counters{HY2: map[string]ByteCounters{"dev-1": {Tx: 10, Rx: 4}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	line2, err := EncodePushMessage(PushMessage{
		Type: "stats", Protocol: ProtoSocks,
		Sample: &Sample{At: 100, Clock: 1.6, Generation: "g", Counters: Counters{Socks: map[string]ByteCounters{"100.64.0.9": {Tx: 1, Rx: 2}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := ReadPushLines(bytes.NewReader(append(line1, line2...)), store)
	if err != nil || n != 2 {
		t.Fatalf("ReadPushLines: n=%d err=%v", n, err)
	}
	ctr := store.Counters()
	if ctr.HY2["dev-1"].Tx != 10 || ctr.Socks["100.64.0.9"].Rx != 2 {
		t.Fatalf("aux counters wrong: %+v", ctr)
	}
	upd := store.ProtocolUpdates()
	if upd[ProtoHY2] != 1 || upd[ProtoSocks] != 1 {
		t.Fatalf("protocol update counts wrong: %v", upd)
	}
	// Unknown fields, wrong type, stale sample and invalid protocol are rejected.
	badLines := []string{
		`{"type":"stats","protocol":"hy2","sample":{"at":101},"extra":1}` + "\n",
		`{"type":"other","protocol":"hy2","sample":{"at":101}}` + "\n",
		`{"type":"stats","protocol":"quic","sample":{"at":101}}` + "\n",
		`{"type":"stats","protocol":"hy2","sample":null}` + "\n",
		`{"type":"stats","protocol":"hy2","sample":{"at":0}}` + "\n",
		`{"type":"stats","protocol":"hy2","sample":{"at":99}}` + "\n", // stale (< 100)
		`not-json` + "\n",
	}
	for _, l := range badLines {
		if _, err := ReadPushLines(strings.NewReader(l), store); err == nil {
			t.Errorf("push line should be rejected: %s", l)
		}
	}
	// A newer sample is accepted.
	newer, _ := EncodePushMessage(PushMessage{Type: "stats", Protocol: ProtoHY2, Sample: &Sample{At: 102, Counters: Counters{HY2: map[string]ByteCounters{"dev-1": {Tx: 20}}}}})
	if _, err := ReadPushLines(bytes.NewReader(newer), store); err != nil {
		t.Fatalf("newer sample rejected: %v", err)
	}
	// Oversized line is rejected by the scanner limit.
	big := strings.Repeat("a", MaxPushLineBytes+10) + "\n"
	if _, err := ReadPushLines(strings.NewReader(big), store); err == nil {
		t.Fatal("oversized push line must be rejected")
	}
}

func TestKickTracksOnlyOnlineGenerationAndWaitsForDrain(t *testing.T) {
	var posts atomic.Int32
	var online atomic.Bool
	online.Store(true)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/online":
			if online.Load() {
				io.WriteString(w, `{"dev_a~1":2,"dev_a~2":1,"dev_b~1":1}`)
			} else {
				io.WriteString(w, `{"dev_a~2":1,"dev_b~1":1}`)
			}
		case "/kick":
			if r.Method != "POST" || r.Header.Get("Authorization") != "secret" {
				t.Error("missing HY2 kick authentication")
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) != `["dev_a~1"]` {
				t.Errorf("wrong clients %s", body)
			}
			posts.Add(1)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer api.Close()
	poller := NewHY2Poller(api.URL+"/traffic", "secret", time.Second)
	kick := func() error {
		return Kick(context.Background(), []string{"dev_a", "dev_a~1"}, poller, nil)
	}
	if !errors.Is(kick(), ErrKickPending) || !errors.Is(kick(), ErrKickPending) {
		t.Fatal("a command response alone must not confirm disconnect")
	}
	unavailable := httptest.NewServer(http.NotFoundHandler()) // pre-upgrade GOST has no /kick
	defer unavailable.Close()
	gost := NewGOSTPoller(unavailable.URL+"/metrics", "probe", "unused", time.Second)
	if err := Kick(context.Background(), []string{"dev_a~1"}, poller, gost); err == nil || errors.Is(err, ErrKickPending) {
		t.Fatalf("GOST failure hidden by normal HY2 drain: %v", err)
	}
	online.Store(false)
	if kick() != nil || posts.Load() != 3 {
		t.Fatalf("drained target was kicked again, posts=%d", posts.Load())
	}
	counters, err := ParseHY2Traffic([]byte(`{"dev_a":{"tx":3,"rx":4},"dev_a~1":{"tx":5,"rx":6},"dev_a~2":{"tx":7,"rx":8}}`))
	if err != nil || len(counters) != 1 || counters["dev_a"] != (ByteCounters{Rx: 15, Tx: 18}) {
		t.Fatalf("generation counters %v: %v", counters, err)
	}
}
