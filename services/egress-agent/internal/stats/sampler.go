package stats

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

// PollFunc fetches cumulative counters for one source.
type PollFunc func(ctx context.Context) (map[string]ByteCounters, error)

// Source binds a protocol label to a poller.
type Source struct {
	Protocol string // ProtoHY2 or ProtoSocks
	Poll     PollFunc
}

// SamplerConfig configures a Sampler.
type SamplerConfig struct {
	Interval   time.Duration
	RingSize   int
	Sources    []Source
	Generation string
	QuotaBytes int64
	Logger     *logx.Logger
	// Now and Mono may be overridden in tests.
	Now  func() time.Time
	Mono func() time.Duration
}

// Sampler polls the proxy loopback stats APIs on each aligned tick, keeps a
// bounded ring of complete samples and serves the /traffic packet.
type Sampler struct {
	interval   time.Duration
	size       int
	sources    []Source
	generation string
	quotaBytes int64
	logger     *logx.Logger
	now        func() time.Time
	mono       func() time.Duration

	mu        sync.Mutex
	ring      []Sample
	lastErr   error
	lastErrAt time.Time
	unhealthy int
}

// NewSampler validates cfg and returns a Sampler.
func NewSampler(cfg SamplerConfig) (*Sampler, error) {
	if cfg.Interval < 100*time.Millisecond {
		cfg.Interval = 2 * time.Second
	}
	if cfg.RingSize <= 0 {
		cfg.RingSize = 8
	}
	if cfg.RingSize > 32 {
		return nil, fmt.Errorf("stats: ring size %d out of range", cfg.RingSize)
	}
	if len(cfg.Sources) == 0 {
		return nil, errors.New("stats: at least one source is required")
	}
	seen := map[string]bool{}
	for _, s := range cfg.Sources {
		if s.Poll == nil {
			return nil, fmt.Errorf("stats: source %q has no poller", s.Protocol)
		}
		if s.Protocol != ProtoHY2 && s.Protocol != ProtoSocks {
			return nil, fmt.Errorf("stats: unknown protocol %q", s.Protocol)
		}
		if seen[s.Protocol] {
			return nil, fmt.Errorf("stats: duplicate source %q", s.Protocol)
		}
		seen[s.Protocol] = true
	}
	if cfg.Generation == "" {
		cfg.Generation = "unknown"
	}
	if cfg.Logger == nil {
		cfg.Logger = logx.New(nil, "egress-ctl", logx.LevelInfo)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Mono == nil {
		cfg.Mono = func() time.Duration { return time.Duration(math.Round(float64(time.Since(startTime)) / float64(time.Microsecond)) * float64(time.Microsecond)) }
	}
	return &Sampler{
		interval: cfg.Interval, size: cfg.RingSize, sources: cfg.Sources,
		generation: cfg.Generation, quotaBytes: cfg.QuotaBytes, logger: cfg.Logger,
		now: cfg.Now, mono: cfg.Mono,
	}, nil
}

var startTime = time.Now()

// Interval returns the configured sampling interval.
func (s *Sampler) Interval() time.Duration { return s.interval }

// SampleOnce polls all sources and, only if every source succeeds, appends an
// aligned sample to the ring. Partial failures return an error and leave a
// gap (no sample) rather than recording misleading counters.
func (s *Sampler) SampleOnce(ctx context.Context) (Sample, error) {
	type result struct {
		proto string
		ctr   map[string]ByteCounters
		err   error
	}
	results := make(chan result, len(s.sources))
	for _, src := range s.sources {
		src := src
		go func() {
			ctr, err := src.Poll(ctx)
			results <- result{proto: src.Protocol, ctr: ctr, err: err}
		}()
	}
	var counters Counters
	var errs []error
	for range s.sources {
		r := <-results
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.proto, r.err))
			continue
		}
		switch r.proto {
		case ProtoHY2:
			counters.HY2 = r.ctr
		case ProtoSocks:
			counters.Socks = r.ctr
		}
	}
	if len(errs) > 0 {
		err := errors.Join(errs...)
		s.mu.Lock()
		s.lastErr = err
		s.lastErrAt = s.now()
		s.unhealthy++
		shouldLog := s.unhealthy == 1 || s.unhealthy%15 == 0
		s.mu.Unlock()
		if shouldLog {
			s.logger.Warn("proxy stats poll failed; sample skipped", "error", err.Error(), "consecutive_failures", s.unhealthy)
		}
		return Sample{}, err
	}

	now := s.now()
	intervalSec := int64(s.interval / time.Second)
	if intervalSec < 1 {
		intervalSec = 1
	}
	at := (now.Unix() / intervalSec) * intervalSec
	clock := math.Round(s.mono().Seconds()*1e6) / 1e6
	sample := Sample{At: at, Clock: clock, Generation: s.generation, Counters: counters}

	s.mu.Lock()
	prevUnhealthy := s.unhealthy
	s.unhealthy = 0
	s.lastErr = nil
	if n := len(s.ring); n > 0 && sample.At <= s.ring[n-1].At {
		// Same wall-clock bucket (e.g. manual SampleOnce in the same second):
		// replace the latest sample instead of duplicating (at).
		if sample.At == s.ring[n-1].At {
			s.ring[n-1] = sample
			s.mu.Unlock()
			return sample, nil
		}
	}
	s.ring = append(s.ring, sample)
	if len(s.ring) > s.size {
		s.ring = append([]Sample(nil), s.ring[len(s.ring)-s.size:]...)
	}
	s.mu.Unlock()
	if prevUnhealthy > 0 {
		s.logger.Info("proxy stats poll recovered", "skipped_samples", prevUnhealthy)
	}
	return sample, nil
}

// Run samples on aligned interval boundaries until ctx is cancelled.
func (s *Sampler) Run(ctx context.Context) {
	intervalSec := int64(s.interval / time.Second)
	if intervalSec < 1 {
		intervalSec = 1
	}
	for {
		now := s.now()
		next := time.Unix((now.Unix()/intervalSec+1)*intervalSec, 0)
		wait := time.Until(next)
		if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		actx, cancel := context.WithTimeout(ctx, s.interval)
		_, _ = s.SampleOnce(actx)
		cancel()
	}
}

// Packet builds the GET /traffic document from the ring. earlier is ascending
// (oldest first) and excludes the newest sample carried at the top level.
func (s *Sampler) Packet(now time.Time) (Packet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 {
		return Packet{}, ErrNoSamples
	}
	latest := s.ring[len(s.ring)-1]
	pkt := Packet{
		At:         latest.At,
		Generation: latest.Generation,
		Clock:      latest.Clock,
		Cycle:      CycleFor(now),
		Counters:   latest.Counters.Clone(),
		Earlier:    make([]Sample, 0, len(s.ring)-1),
	}
	pkt.Cycle.QuotaBytes = s.quotaBytes
	for _, sample := range s.ring[:len(s.ring)-1] {
		cp := sample
		cp.Counters = sample.Counters.Clone()
		pkt.Earlier = append(pkt.Earlier, cp)
	}
	sort.SliceStable(pkt.Earlier, func(i, j int) bool { return pkt.Earlier[i].At < pkt.Earlier[j].At })
	return pkt, nil
}

// Latest returns the newest sample if any.
func (s *Sampler) Latest() (Sample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 {
		return Sample{}, false
	}
	cp := s.ring[len(s.ring)-1]
	cp.Counters = cp.Counters.Clone()
	return cp, true
}

// Health reports whether the last poll succeeded and when the newest sample
// was recorded.
func (s *Sampler) Health() (ok bool, lastAt time.Time, lastErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 {
		return false, time.Time{}, s.lastErr
	}
	return s.unhealthy == 0, time.Unix(s.ring[len(s.ring)-1].At, 0), s.lastErr
}

// Fresh reports whether the newest sample is within staleAfter of now.
func (s *Sampler) Fresh(now time.Time, staleAfter time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ring) == 0 {
		return false
	}
	age := now.Sub(time.Unix(s.ring[len(s.ring)-1].At, 0))
	return age <= staleAfter
}

// GenerationFor derives a stable generation digest for the stats sampler from
// the host boot id and the proxy stats secrets. A host reboot (fresh boot id)
// or regenerated stats secrets changes the generation; control treats a
// generation change as a counter-baseline reset (gap), never as a delta.
func GenerationFor(bootID string, secrets ...string) string {
	h := sha256.New()
	h.Write([]byte(strings.TrimSpace(bootID)))
	for _, sec := range secrets {
		sum := sha256.Sum256([]byte(sec))
		h.Write([]byte("|"))
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}
