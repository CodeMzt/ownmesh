// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

type config struct {
	Dir        string     `json:"dir"`
	ControlURL string     `json:"control_url"`
	Hostname   string     `json:"hostname"`
	AuthKey    string     `json:"auth_key"`
	ControlIP  netip.Addr `json:"control_ip"`
	Domains    []string   `json:"domains"`
	Password   string     `json:"password"`
}

var (
	v4       = netip.MustParsePrefix("100.64.0.0/10")
	v6       = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	label    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	password = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)
)

func overlayIP(ip netip.Addr) bool {
	return ip.Zone() == "" && (v4.Contains(ip) || v6.Contains(ip))
}

func domain(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

// The caller retains the reader to detect EOF after the single config line.
func readConfig(input *bufio.Reader) (config, bool) {
	var c config
	line, err := input.ReadSlice('\n')
	defer clear(line)
	if err != nil || !json.Valid(line) {
		return config{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || !password.MatchString(c.Password) || !label.MatchString(c.Hostname) ||
		!v4.Contains(c.ControlIP) || len(c.Domains) == 0 || strings.ContainsAny(c.AuthKey, "\r\n\x00") {
		return config{}, false
	}
	c.Dir = filepath.Clean(c.Dir)
	if !filepath.IsAbs(c.Dir) || c.Dir == filepath.Dir(c.Dir) || strings.HasPrefix(c.Dir, `\\`) || strings.ContainsRune(c.Dir, 0) {
		return config{}, false
	}
	u, err := url.Parse(c.ControlURL)
	if err != nil || u.Scheme != "https" || u.User != nil || !domain(u.Hostname()) ||
		(u.Host != u.Hostname() && u.Host != u.Hostname()+":443") || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return config{}, false
	}
	c.ControlURL = "https://" + u.Host
	for i, name := range c.Domains {
		if !domain(name) {
			return config{}, false
		}
		c.Domains[i] = strings.ToLower(name)
	}
	return c, true
}
