// Package stats implements the egress traffic sampler served on
// egress-ctl's HTTPS listener as GET /traffic, the loopback stats collectors
// for Hysteria trafficStats and GOST metrics, and the optional auxiliary
// proxy-stats.sock push protocol.
//
// OwnMesh counter direction convention, independent of upstream naming:
//
//	tx = bytes sent by the egress server to the client  (client download / down)
//	rx = bytes received by the egress server from the client (client upload / up)
package stats

import (
	"errors"
	"time"
)

// Protocol labels used in counters and metrics.
const (
	ProtoHY2   = "hy2"
	ProtoSocks = "socks"
)

// ByteCounters is one device's (or client address's) cumulative byte counters.
type ByteCounters struct {
	Tx uint64 `json:"tx"`
	Rx uint64 `json:"rx"`
}

// Up returns client-to-server bytes (rx).
func (b ByteCounters) Up() uint64 { return b.Rx }

// Down returns server-to-client bytes (tx).
func (b ByteCounters) Down() uint64 { return b.Tx }

// Counters holds per-protocol cumulative counters.
//
// HY2 counters are keyed by authenticated device id (from Hysteria's
// trafficStats API id field, which is the OwnMesh device id returned by
// /auth/hy2). SOCKS counters are keyed by overlay client IP address (GOST
// labels metrics by client address; control resolves the address against its
// inventory snapshot).
type Counters struct {
	HY2   map[string]ByteCounters `json:"hy2,omitempty"`
	Socks map[string]ByteCounters `json:"socks,omitempty"`
}

// Clone returns a deep copy.
func (c Counters) Clone() Counters {
	out := Counters{}
	if c.HY2 != nil {
		out.HY2 = make(map[string]ByteCounters, len(c.HY2))
		for k, v := range c.HY2 {
			out.HY2[k] = v
		}
	}
	if c.Socks != nil {
		out.Socks = make(map[string]ByteCounters, len(c.Socks))
		for k, v := range c.Socks {
			out.Socks[k] = v
		}
	}
	return out
}

// Sample is one sampler tick.
type Sample struct {
	At         int64    `json:"at"`         // unix seconds aligned to the sample interval
	Clock      float64  `json:"clock"`      // sender monotonic clock in seconds
	Generation string   `json:"generation"` // source generation digest
	Counters   Counters `json:"counters"`
}

// Cycle describes the quota cycle of the traffic packet.
type Cycle struct {
	Start      int64 `json:"start"`       // unix seconds, inclusive
	End        int64 `json:"end"`         // unix seconds, exclusive
	QuotaBytes int64 `json:"quota_bytes"` // 0 when no quota is configured
}

// Packet is the JSON document served on GET /traffic (docs/design/03 §5.1/5.2):
// {at, generation, counters, clock, cycle, earlier[]}.
type Packet struct {
	At         int64    `json:"at"`
	Generation string   `json:"generation"`
	Clock      float64  `json:"clock"`
	Cycle      Cycle    `json:"cycle"`
	Counters   Counters `json:"counters"`
	Earlier    []Sample `json:"earlier"`
}

// ErrNoSamples is returned when no sampler tick has completed yet.
var ErrNoSamples = errors.New("stats: no traffic samples collected yet")

// MaxCounterKeys bounds the number of counter keys accepted per message or
// response so a misbehaving peer cannot exhaust memory.
const MaxCounterKeys = 100000

// CycleFor returns the UTC calendar-month cycle containing now (unix seconds).
// OwnMesh does not configure per-cycle quotas in egress-ctl, so QuotaBytes is
// left at 0 (unknown/unlimited) unless the caller overrides it.
func CycleFor(now time.Time) Cycle {
	t := now.UTC()
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	return Cycle{Start: start.Unix(), End: end.Unix()}
}
