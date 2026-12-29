// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal HarmonyOS sing-box VPN runtime (adapted platform interface from
// singbox_harmony under GPL-3.0-or-later; no UI, no overrides, no config dumps).
//go:build openharmony && cgo

package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/protocol/tailscale"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/net/dnscache"
)

const (
	maxConfigBytes = 262144
	maxPathBytes   = 4096
	maxNameBytes   = 63

	rcOK             = 0
	rcInvalidInput   = 1
	rcAlreadyRunning = 2
	rcConfigRejected = 3
	rcDupFailed      = 4
	rcStartFailed    = 5
	rcPanic          = 6
)

var (
	lifecycle sync.Mutex
	running   *libbox.CommandServer
)

func init() {
	// Tailscale defaults to the pure Go resolver on Linux. The OHOS Go
	// toolchain uses Linux build tags, but only its platform resolver
	// knows the physical network DNS. There is no loopback DNS daemon.
	dnscache.Get().Forward = net.DefaultResolver
}

type stringIterator struct {
	values []string
	at     int
}

func (i *stringIterator) HasNext() bool { return i.at < len(i.values) }
func (i *stringIterator) Len() int32    { return int32(len(i.values)) }
func (i *stringIterator) Next() string  { v := i.values[i.at]; i.at++; return v }

type interfaceIterator struct {
	values []*libbox.NetworkInterface
	at     int
}

func (i *interfaceIterator) HasNext() bool                  { return i.at < len(i.values) }
func (i *interfaceIterator) Next() *libbox.NetworkInterface { v := i.values[i.at]; i.at++; return v }

type harmonyPlatform struct {
	tunFd        int32
	tunHandedOff atomic.Bool
	iface        string
	tunName      string
	netID        int32
	mu           sync.Mutex
	listener     libbox.InterfaceUpdateListener
}

var _ libbox.PlatformInterface = (*harmonyPlatform)(nil)

func (*harmonyPlatform) LocalDNSTransport() libbox.LocalDNSTransport { return nil }
func (*harmonyPlatform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (p *harmonyPlatform) AutoDetectInterfaceControl(fd int32) error {
	return bindPhysicalSocket(fd, p.netID)
}
func (p *harmonyPlatform) OpenTun(libbox.TunOptions) (int32, error) {
	if !p.tunHandedOff.CompareAndSwap(false, true) {
		return -1, errors.New("tun already opened")
	}
	return p.tunFd, nil
}
func (p *harmonyPlatform) TunName() string { return p.tunName }
func (*harmonyPlatform) UseProcFS() bool   { return false }
func (*harmonyPlatform) FindConnectionOwner(int32, string, int32, string, int32) (*libbox.ConnectionOwner, error) {
	return nil, errors.New("unsupported")
}
func (p *harmonyPlatform) StartDefaultInterfaceMonitor(l libbox.InterfaceUpdateListener) error {
	interfaces, err := nativeInterfaces()
	if err != nil {
		return err
	}
	for _, it := range interfaces {
		if it.Name == p.iface {
			p.mu.Lock()
			p.listener = l
			p.mu.Unlock()
			l.UpdateDefaultInterface(it.Name, it.Index, false, false)
			return nil
		}
	}
	return errors.New("physical interface missing")
}
func (p *harmonyPlatform) CloseDefaultInterfaceMonitor(libbox.InterfaceUpdateListener) error {
	p.mu.Lock()
	p.listener = nil
	p.mu.Unlock()
	return nil
}
func (*harmonyPlatform) GetInterfaces() (libbox.NetworkInterfaceIterator, error) {
	interfaces, err := nativeInterfaces()
	if err != nil {
		return nil, err
	}
	return &interfaceIterator{values: interfaces}, nil
}
func (*harmonyPlatform) UnderNetworkExtension() bool                              { return true }
func (*harmonyPlatform) IncludeAllNetworks() bool                                 { return true }
func (*harmonyPlatform) ClearDNSCache()                                           {}
func (*harmonyPlatform) SendNotification(*libbox.Notification) error              { return nil }
func (*harmonyPlatform) CancelNotification(string, int32) error                   { return nil }
func (*harmonyPlatform) StartNeighborMonitor(libbox.NeighborUpdateListener) error { return errors.New("unsupported") }
func (*harmonyPlatform) CloseNeighborMonitor(libbox.NeighborUpdateListener) error { return nil }
func (*harmonyPlatform) RegisterMyInterface(string)                               {}
func (*harmonyPlatform) UsePlatformShell() bool                                   { return false }
func (*harmonyPlatform) CheckPlatformShell() error                                { return errors.New("unsupported") }
func (*harmonyPlatform) OpenShellSession(*libbox.PlatformUser, string, libbox.StringIterator, string, int32, int32) (libbox.ShellSession, error) {
	return nil, errors.New("unsupported")
}
func (*harmonyPlatform) LookupUser(string) (*libbox.PlatformUser, error) { return nil, errors.New("unsupported") }
func (*harmonyPlatform) LookupSFTPServer() (string, error)               { return "", errors.New("unsupported") }
func (*harmonyPlatform) ReadSystemSSHHostKey() (string, error)           { return "", errors.New("unsupported") }
func (*harmonyPlatform) TailscaleHostname() string                       { return "" }
func (*harmonyPlatform) UsePlatformBridge() bool                         { return false }
func (*harmonyPlatform) CreateBridge(*libbox.BridgeOptions) (libbox.BridgeSession, error) {
	return nil, errors.New("unsupported")
}
func (*harmonyPlatform) ReadWIFIState() *libbox.WIFIState { return nil }

type commandHandler struct{}

func (*commandHandler) ServiceStop() error   { return nil }
func (*commandHandler) ServiceReload() error { return errors.New("unsupported") }
func (*commandHandler) GetSystemProxyStatus() (*libbox.SystemProxyStatus, error) {
	return &libbox.SystemProxyStatus{}, nil
}
func (*commandHandler) SetSystemProxyEnabled(bool) error { return errors.New("unsupported") }
func (*commandHandler) TriggerNativeCrash() error        { return errors.New("unsupported") }
func (*commandHandler) WriteDebugMessage(string)         {}
func (*commandHandler) ConnectSSHAgent() (int32, error)  { return -1, errors.New("unsupported") }

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func kernelConfig(cfg string) (string, bool) {
	if len(cfg) == 0 || len(cfg) > maxConfigBytes || !utf8.ValidString(cfg) {
		return "", false
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cfg), &root); err != nil || len(root) != 5 {
		return "", false
	}
	for _, k := range []string{"endpoints", "inbounds", "outbounds", "dns", "route"} {
		if _, ok := root[k]; !ok {
			return "", false
		}
	}
	// Only the local adapter selects the CA store. The Harmony sandbox does
	// not expose the Linux paths probed by Go's system pool.
	root["certificate"] = json.RawMessage(`{"store":"mozilla"}`)
	b, err := json.Marshal(root)
	return string(b), err == nil
}

func validName(s string) bool {
	return len(s) > 0 && len(s) <= maxNameBytes && !hasControl(s) && !strings.ContainsAny(s, " \t/")
}

func validWorkDir(s string) bool {
	return len(s) > 0 && len(s) <= maxPathBytes && strings.HasPrefix(s, "/") && !hasControl(s)
}

func startVPN(cfg string, tunFd int, workDir, iface, tunName string, netID int) (code int) {
	cfg, ok := kernelConfig(cfg)
	if !ok || tunFd < 0 || netID <= 0 || !validWorkDir(workDir) || !validName(iface) || !validName(tunName) {
		return rcInvalidInput
	}
	lifecycle.Lock()
	defer lifecycle.Unlock()
	defer func() {
		if recover() != nil {
			code = rcPanic
		}
	}()
	if running != nil {
		return rcAlreadyRunning
	}
	if err := libbox.CheckConfig(cfg); err != nil {
		return rcConfigRejected
	}
	// Remove the crash snapshot left by pre-fix tablet trial builds.
	if err := os.Remove(filepath.Join(workDir, "configuration.json")); err != nil && !os.IsNotExist(err) {
		return rcStartFailed
	}
	dupFd, err := dupTunFd(tunFd)
	if err != nil {
		return rcDupFailed
	}
	if err := libbox.Setup(&libbox.SetupOptions{
		BasePath:          workDir,
		WorkingPath:       workDir,
		TempPath:          workDir,
		LogMaxLines:       0,
		OomKillerDisabled: true,
	}); err != nil {
		closeFd(dupFd)
		return rcStartFailed
	}
	platform := &harmonyPlatform{
		tunFd:   int32(dupFd),
		iface:   iface,
		tunName: tunName,
		netID:   int32(netID),
	}
	server, err := libbox.NewCommandServer(&commandHandler{}, platform)
	if err != nil {
		closeFd(dupFd)
		return rcStartFailed
	}
	if err := server.StartOrReloadService(cfg, &libbox.OverrideOptions{}); err != nil {
		_ = server.CloseService()
		server.Close()
		if !platform.tunHandedOff.Load() {
			closeFd(dupFd)
		}
		return rcStartFailed
	}
	running = server
	return rcOK
}

// Starting the TUN does not mean the overlay has joined. Inspect only the
// local backend and its own addresses, never a peer list or a network probe.
func vpnReady() bool {
	if !lifecycle.TryLock() {
		return false
	}
	defer lifecycle.Unlock()
	if running == nil {
		return false
	}
	instance := running.Instance()
	if instance == nil || instance.Box() == nil {
		return false
	}
	endpoint, _ := instance.Box().Endpoint().Get("overlay")
	overlay, ok := endpoint.(*tailscale.Endpoint)
	if !ok || overlay == nil || overlay.Server() == nil {
		return false
	}
	server := overlay.Server()
	backend := server.ExportLocalBackend()
	if backend == nil {
		return false
	}
	// Running requires an existing live peer or relay. Once control has
	// supplied our address, the first management dial can bring that path
	// up. The app still requires a successful authenticated-origin probe.
	if state := backend.State(); state != ipn.Starting && state != ipn.Running {
		return false
	}
	ip4, _ := server.TailscaleIPs()
	return ip4.Is4() && !ip4.IsUnspecified()
}

func stopVPN() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running == nil {
		return
	}
	_ = running.CloseService()
	running.Close()
	running = nil
}
