package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

const (
	CheckSocket  = "/run/ownmesh/firewall/check.sock"
	checkTimeout = 4 * time.Second
	maxProof     = 384
	maxTable     = 128 * 1024
)

var (
	namespacePattern = regexp.MustCompile("^net:\\[[0-9]{1,20}\\]/user:\\[[0-9]{1,20}\\]$")
	digestPattern    = regexp.MustCompile("^[0-9a-f]{64}$")
)

// Numeric nft list output is deliberately compared as a complete ordered
// program. Only indentation, blank lines, and known compiler representations
// change. Never strip comments, tokens, or unknown expressions from the live
// rules. Unknown output formats fail closed.
func canonicalNFT(plan *Plan) (string, error) {
	rendered, err := RenderNFT(plan)
	if err != nil {
		return "", err
	}
	_, body, ok := strings.Cut(rendered, "\ndelete table inet ownmesh_egress\n")
	if !ok {
		return "", errors.New("firewall: unexpected table declaration")
	}
	replacer := strings.NewReplacer(
		"ct state established ct direction reply", "ct state 0x2 ct direction 1",
		"fib daddr type != unicast", "fib daddr type != 1",
		"meta l4proto { tcp, udp }", "meta l4proto { 6, 17 }",
		// nft merges adjacent intervals within these constant anonymous sets.
		"224.0.0.0/4, 240.0.0.0/4 } counter drop", "224.0.0.0/3 } counter drop",
		"{ ::/128, ::1/128, ::ffff:0:0/96, ", "{ ::/127, ::ffff:0.0.0.0/96, ",
	)
	return layout(replacer.Replace(body)), nil
}

func layout(body string) string {
	var out strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if s := strings.Trim(line, " \t"); s != "" {
			out.WriteString(s)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func checkTable(plan *Plan, live []byte) error {
	want, err := canonicalNFT(plan)
	if err != nil {
		return err
	}
	// The kernel/libnftables may print the final interval of a constant
	// anonymous set as an explicit range instead of a merged prefix
	// (observed with nftables 1.0.6 on Linux 6.8). Both spellings denote
	// exactly the same address set, so normalize only these known pairs.
	liveReplacer := strings.NewReplacer(
		"224.0.0.0-255.255.255.255", "224.0.0.0/3",
		"ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ff00::/8",
	)
	if len(live) > maxTable || layout(liveReplacer.Replace(string(live))) != want {
		return errors.New("firewall: installed inet ownmesh_egress differs from the expected UID policy")
	}
	return nil
}

// A changed proxy configuration cannot inherit the controller's approval.
func checkPair(ctl *config.CtlConfig, proxy *config.ProxyConfig) error {
	c, p := ctl.Identity, proxy.Identity
	e, l := ctl.Egress, proxy.Listeners
	_, port, err := net.SplitHostPort(l.HY2Listen)
	if err != nil || c.CtlUID != config.DefaultCtlUID || c.ProxyUID != config.DefaultProxyUID ||
		p.CtlUID != c.CtlUID || p.ProxyUID != c.ProxyUID || p.EgressGID != c.EgressGID ||
		e.OverlayIPv4 != l.OverlayIP || e.SOCKSPort != l.SOCKSPort ||
		e.RelayPortMin != l.RelayPortMin || e.RelayPortMax != l.RelayPortMax ||
		strconv.Itoa(e.HY2PublicPort) != port || !slices.Equal(dedupSortedPorts(e.BlockedPorts), dedupSortedPorts(l.BlockedPorts)) {
		return errors.New("firewall: controller and proxy UID or listener mismatch")
	}
	for _, pair := range [][2]string{
		{ctl.Stats.HY2PollURL, proxy.Stats.HY2StatsBind},
		{ctl.Stats.GOSTPollURL, proxy.Stats.GOSTStatsBind},
	} {
		parsed, err := url.Parse(pair[0])
		if err != nil || parsed.Host != pair[1] {
			return errors.New("firewall: stats endpoint mismatch")
		}
	}
	return nil
}

// A separate writer avoids inheriting bytes.Buffer.ReadFrom in os/exec.
type tableWriter struct{ b *bytes.Buffer }

func (w tableWriter) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > maxTable {
		return 0, errors.New("firewall: oversize nft table")
	}
	return w.b.Write(p)
}

func namespace() (string, error) {
	netns, netErr := os.Readlink("/proc/thread-self/ns/net")
	userns, err := os.Readlink("/proc/thread-self/ns/user")
	ns := netns + "/" + userns
	if err != nil || netErr != nil || !namespacePattern.MatchString(ns) {
		return "", errors.New("firewall: Linux network namespace unavailable")
	}
	return ns, nil
}

// Hash the validated structure as well as the file to bind computed defaults.
// OMFW1 is the verifier ABI. Incompatible policy semantics require a new ABI.
func effectiveDigest(cfg any) (string, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", errors.New("firewall: cannot encode effective configuration")
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// Attest is invoked once per root-owned socket activation. It takes all
// inputs from the protected host service definition, never from the client.
// No publication, table creation or rule replacement is performed here.
func Attest(ctl *config.CtlConfig, ctlDigest string, proxyPath string, resolvers, controlIPs []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("firewall: attestation requires the host verifier")
	}
	proxy, proxyDigest, err := config.LoadProxyWithDigest(proxyPath)
	if err != nil {
		return err
	}
	if err := checkPair(ctl, proxy); err != nil {
		return err
	}
	plan, err := BuildPlan(ctl, resolvers, controlIPs...)
	if err != nil {
		return err
	}
	ns, err := namespace()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-s", "-n", "list", "table", "inet", "ownmesh_egress")
	cmd.Env = []string{"LC_ALL=C"}
	var live bytes.Buffer
	cmd.Stdout = tableWriter{&live}
	if err := cmd.Run(); err != nil {
		return errors.New("firewall: cannot list inet ownmesh_egress")
	}
	if err := checkTable(plan, live.Bytes()); err != nil {
		return err
	}
	ctlEffective, err := effectiveDigest(ctl)
	if err != nil {
		return err
	}
	proxyEffective, err := effectiveDigest(proxy)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "OMFW1 %s %s %s %s %s\n", ns, ctlDigest, proxyDigest, ctlEffective, proxyEffective)
	return err
}

func checkProof(data []byte, ns, digest, effective string, uid int) error {
	fields := strings.Split(strings.TrimSuffix(string(data), "\n"), " ")
	if len(data) > maxProof || len(data) == 0 || data[len(data)-1] != '\n' || len(fields) != 6 ||
		fields[0] != "OMFW1" || !namespacePattern.MatchString(ns) || fields[1] != ns ||
		!digestPattern.MatchString(fields[2]) || !digestPattern.MatchString(fields[3]) ||
		!digestPattern.MatchString(fields[4]) || !digestPattern.MatchString(fields[5]) {
		return errors.New("firewall: invalid verifier reply or network namespace")
	}
	if (uid == config.DefaultCtlUID && fields[2] == digest && fields[4] == effective) || (uid == config.DefaultProxyUID && fields[3] == digest && fields[5] == effective) {
		return nil
	}
	return errors.New("firewall: configuration digest mismatch")
}

// Require must succeed before any token read, child launch or listener bind.
// No cache or environment override is allowed.
func Require(uid int, digest string, cfg any) error {
	if os.Geteuid() != uid || (uid != config.DefaultCtlUID && uid != config.DefaultProxyUID) {
		return errors.New("firewall: unexpected egress process UID")
	}
	ns, err := namespace()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(checkTimeout)
	conn, err := net.DialTimeout("unix", CheckSocket, checkTimeout)
	if err != nil {
		return errors.New("firewall: host verifier unavailable")
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := (uds.Checker{ExpectedUID: 0}).Check(conn); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxProof+1))
	if err != nil {
		return errors.New("firewall: incomplete verifier reply")
	}
	effective, err := effectiveDigest(cfg)
	if err != nil {
		return err
	}
	return checkProof(data, ns, digest, effective, uid)
}
