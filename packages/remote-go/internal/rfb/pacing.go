// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import "time"

// Clock is the injected time source for request pacing (deterministic tests).
type Clock interface {
	Now() time.Time
}

// Quality selects request-based FramebufferUpdateRequest pacing. 1.x never
// negotiates Continuous Updates; presets only change the requested cadence
// (60/30/15 updates per second for smooth/balanced/low). Achieved FPS may be
// lower and is reported separately by callers.
type Quality string

const (
	QualitySmooth   Quality = "smooth"
	QualityBalanced Quality = "balanced"
	QualityLow      Quality = "low"
	QualityAuto     Quality = "auto"
)

// RequestedUpdatesPerSecond returns 60/30/15 for smooth/balanced/low. For auto
// the currently selected tier is used (defaults to balanced).
func RequestedUpdatesPerSecond(q Quality) (int, bool) {
	switch q {
	case QualitySmooth:
		return 60, true
	case QualityBalanced:
		return 30, true
	case QualityLow:
		return 15, true
	default:
		return 0, false
	}
}

// Interval returns the requested request interval for a concrete preset.
func (q Quality) Interval() (time.Duration, error) {
	n, ok := RequestedUpdatesPerSecond(q)
	if !ok {
		return 0, fail(ErrProtocolError, "unknown quality preset")
	}
	return time.Second / time.Duration(n), nil
}

// Pacing decides when the next incremental FramebufferUpdateRequest is due.
// Auto starts at balanced and switches tiers with hysteresis based on observed
// round-trip latency and pending queue depth; it never changes resolution,
// colour depth, or encoding fidelity.
type Pacing struct {
	clock      Clock
	quality    Quality
	autoTier   Quality
	last       time.Time
	hasLast    bool
	badStreak  int
	goodStreak int
}

const (
	autoSlowLatency = 120 * time.Millisecond
	autoFastLatency = 45 * time.Millisecond
	autoBadNeeded   = 3
	autoGoodNeeded  = 10
	autoQueueBad    = 3
)

// NewPacing creates a pacer. Auto starts at balanced.
func NewPacing(clock Clock, q Quality) (*Pacing, error) {
	if clock == nil {
		return nil, fail(ErrProtocolError, "pacing requires a clock")
	}
	switch q {
	case QualitySmooth, QualityBalanced, QualityLow, QualityAuto:
	default:
		return nil, fail(ErrProtocolError, "unknown quality preset")
	}
	return &Pacing{clock: clock, quality: q, autoTier: QualityBalanced}, nil
}

// SetQuality changes the preset (auto keeps/reset its tier to balanced).
func (p *Pacing) SetQuality(q Quality) error {
	switch q {
	case QualitySmooth, QualityBalanced, QualityLow, QualityAuto:
	default:
		return fail(ErrProtocolError, "unknown quality preset")
	}
	if q != p.quality {
		p.quality = q
		if q == QualityAuto {
			p.autoTier = QualityBalanced
			p.badStreak, p.goodStreak = 0, 0
		}
	}
	return nil
}

// Quality returns the configured preset.
func (p *Pacing) Quality() Quality { return p.quality }

// CurrentTier returns the concrete cadence tier (smooth/balanced/low).
func (p *Pacing) CurrentTier() Quality {
	if p.quality == QualityAuto {
		return p.autoTier
	}
	return p.quality
}

// Interval returns the current concrete request interval.
func (p *Pacing) Interval() time.Duration {
	d, _ := p.CurrentTier().Interval()
	return d
}

// Due reports whether the next request may be sent now.
func (p *Pacing) Due() bool {
	if !p.hasLast {
		return true
	}
	return !p.clock.Now().Before(p.last.Add(p.Interval()))
}

// MarkRequest records that a FramebufferUpdateRequest was sent.
func (p *Pacing) MarkRequest() {
	p.last = p.clock.Now()
	p.hasLast = true
}

// NextDue returns the clock time at which the next request is due (zero time
// if a request is due immediately).
func (p *Pacing) NextDue() time.Time {
	if !p.hasLast {
		return time.Time{}
	}
	return p.last.Add(p.Interval())
}

// Observe feeds one completed update's round-trip latency and pending queue
// depth into the Auto tier hysteresis state machine. Non-auto presets ignore
// observations.
func (p *Pacing) Observe(latency time.Duration, queueDepth int) {
	if p.quality != QualityAuto {
		return
	}
	if latency > autoSlowLatency || queueDepth >= autoQueueBad {
		p.badStreak++
		p.goodStreak = 0
	} else if latency < autoFastLatency && queueDepth <= 0 {
		p.goodStreak++
		p.badStreak = 0
	} else {
		p.badStreak, p.goodStreak = 0, 0
	}
	if p.badStreak >= autoBadNeeded {
		p.badStreak = 0
		switch p.autoTier {
		case QualitySmooth:
			p.autoTier = QualityBalanced
		case QualityBalanced:
			p.autoTier = QualityLow
		}
	} else if p.goodStreak >= autoGoodNeeded {
		p.goodStreak = 0
		switch p.autoTier {
		case QualityLow:
			p.autoTier = QualityBalanced
		case QualityBalanced:
			p.autoTier = QualitySmooth
		}
	}
}
