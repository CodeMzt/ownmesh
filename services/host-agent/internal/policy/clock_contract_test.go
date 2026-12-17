// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestManagerWallClockSkewNeverExtendsDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{name: "host_clock_300s_behind", offset: -300 * time.Second},
		{name: "host_clock_300s_ahead", offset: 300 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			issued := base
			wallNow := base.Add(tc.offset)
			fc := newFakeClock()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nonce := r.URL.Query().Get("nonce")
				env := buildEnvelope(t, HostPolicyPrefix, basePayload(
					nonce, 5, issued, 120*time.Second,
					[]KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj},
				), keyHP0)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(env)
			}))
			defer srv.Close()

			store, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
			rev := &fakeRevoker{}
			m, al := managerForTest(t, srv.URL, store, fc, func() time.Time { return wallNow }, 120*time.Second, rev)
			fetchStart := mustElapsed(t, fc)
			if err := m.FetchOnce(t.Context()); err != nil {
				t.Fatalf("fetch with allowed wall skew: %v", err)
			}
			lease := m.Current()
			if lease == nil {
				t.Fatal("accepted wall-skewed response did not install a lease")
			}
			if lease.FetchStart != fetchStart || lease.Deadline != fetchStart+120*time.Second || lease.SignedDuration != 120*time.Second {
				t.Fatalf("lease deadline extended by wall skew: %+v", lease)
			}
			// Advance only the monotonic clock to the signed deadline. The wall
			// clock remains inside the permitted skew (and for the behind-clock
			// case before the signed expires_at); the lease must still expire.
			fc.Add(119 * time.Second)
			if m.Current() == nil {
				t.Fatal("lease expired before the monotonic deadline")
			}
			fc.Add(time.Second)
			m.CheckDeadline()
			if m.Current() != nil {
				t.Fatal("wall clock skew extended the lease past the monotonic deadline")
			}
			if rev.closeCount() == 0 || !al.HasMatch("lease_expired", "lease_expired") {
				t.Fatalf("deadline enforcement did not close channels: %+v", al.Events())
			}
		})
	}
}
