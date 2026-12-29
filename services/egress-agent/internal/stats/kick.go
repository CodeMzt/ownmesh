package stats

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// Kick uses the same private listeners, credentials, and bounded clients as
// sampling. Never fall back to restarting a listener shared by other devices.
func Kick(ctx context.Context, ids []string, hy2 *HY2Poller, gost *GOSTPoller) error {
	if (hy2 == nil && gost == nil) || len(ids) == 0 {
		return errors.New("kick: no configured target")
	}
	var gostErr error
	if gost != nil {
		body, _ := json.Marshal(ids)
		gostErr = gost.kick(ctx, body)
	}
	if hy2 != nil {
		if err := hy2.kick(ctx, ids); gostErr == nil {
			return err
		}
	}
	return gostErr
}

func (p *GOSTPoller) kick(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.URL.Path, req.URL.RawQuery = "/kick", ""
	req.SetBasicAuth(p.Username, p.Password)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("gost: kick not confirmed")
	}
	return nil
}

// ErrKickPending is a normal drain, not a transport error. In Hysteria
// 2.14, /kick sets one flag per ID consumed on the next traffic callback.
// Multiple QUIC connections with the same ID require repeated observations.
var ErrKickPending = errors.New("hy2: still online")

func (p *HY2Poller) kick(ctx context.Context, ids []string) error {
	check, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return err
	}
	check.URL.Path, check.URL.RawQuery = "/online", ""
	check.Header.Set("Authorization", p.Secret)
	data, err := doLimited(p.Client, check)
	if err != nil {
		return err
	}
	var online map[string]int
	if json.Unmarshal(data, &online) != nil || online == nil {
		return errors.New("hy2: invalid online response")
	}
	var active []string
	for _, id := range ids {
		if online[id] > 0 {
			active = append(active, id)
		}
	}
	if len(active) == 0 {
		return nil
	}
	// Never arm a kick for an absent client (it could apply to a later login).
	body, _ := json.Marshal(active)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.URL.Path, req.URL.RawQuery = "/kick", ""
	req.Header.Set("Authorization", p.Secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("hy2: kick rejected")
	}
	return ErrKickPending
}
