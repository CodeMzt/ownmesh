// SPDX-License-Identifier: MIT
// Run inside the patched github.com/go-gost/x v0.28.1 handler/socks/v5 package.
package v5

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/go-gost/x/metrics"
)

// Feed one unrelated source, then a client datagram, to the real filter.
type ownmeshPackets struct {
	net.PacketConn
	reads int
}

func (pc *ownmeshPackets) ReadFrom(buf []byte) (int, net.Addr, error) {
	pc.reads++
	if pc.reads == 1 {
		return copy(buf, "unrelated"), &net.UDPAddr{IP: net.IPv4(100, 64, 0, 99), Port: 32000}, nil
	}
	return copy(buf, "up"), &net.UDPAddr{IP: net.IPv4(100, 64, 0, 7), Port: 32001}, nil
}

func (pc *ownmeshPackets) WriteTo(buf []byte, _ net.Addr) (int, error) { return len(buf), nil }

func TestOwnMeshUDPClientMetrics(t *testing.T) {
	defer metrics.Enable(metrics.IsEnabled())
	metrics.Enable(true)
	service := "ownmesh-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	pc := clientMetricsConn(service, &ownmeshPackets{}, net.IPv4(100, 64, 0, 7))
	n, peer, err := pc.ReadFrom(make([]byte, 64))
	if n != 2 || err != nil {
		t.Fatalf("unexpected accepted datagram: n=%d err=%v", n, err)
	}
	if _, err := pc.WriteTo([]byte("down"), peer); err != nil {
		t.Fatal(err)
	}
	families, err := metrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		string(metrics.MetricServiceTransferInputBytesCounter):  2,
		string(metrics.MetricServiceTransferOutputBytesCounter): 4,
	}
	for _, family := range families {
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["service"] != service {
				continue
			}
			expected, ok := want[family.GetName()]
			if !ok || labels["client"] != "100.64.0.7" || metric.GetCounter().GetValue() != expected {
				t.Fatalf("unexpected UDP attribution %s client=%s value=%v", family.GetName(), labels["client"], metric.GetCounter().GetValue())
			}
			delete(want, family.GetName())
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing counters: %v", want)
	}
}
