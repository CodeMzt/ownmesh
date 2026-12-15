// Package tlsmgr manages the OwnMesh egress P-256 certificate pairs
// (egress-tls/{hy2,metrics}) and the pin-staged renewal workflow:
//
//	generate new pair -> stage new SPKI pin with control -> wait for drain /
//	operator confirmation -> atomically replace cert/key -> signal proxy reload
//	-> retire the old pin.
//
// On any failure the previously installed pair and pin stay active.
package tlsmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/fsutil"
)

// GenerateOptions controls self-signed P-256 certificate generation.
type GenerateOptions struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
	NotBefore   time.Time
	NotAfter    time.Time
	// Rand overrides crypto/rand.Reader in tests.
	Rand *strings.Reader
}

// Pair is an in-memory P-256 certificate/key pair with its SPKI pin.
type Pair struct {
	CertPEM   []byte
	KeyPEM    []byte
	Cert      *x509.Certificate
	SPKIDER   []byte
	Pin       string
	NotBefore time.Time
	NotAfter  time.Time
}

// DefaultOptions builds generation options for a 365-day self-signed cert.
func DefaultOptions(commonName string, dnsNames []string, validityDays int, now time.Time) GenerateOptions {
	if validityDays <= 0 {
		validityDays = 365
	}
	if now.IsZero() {
		now = time.Now()
	}
	return GenerateOptions{
		CommonName: commonName,
		DNSNames:   dnsNames,
		NotBefore:  now.Add(-5 * time.Minute),
		NotAfter:   now.AddDate(0, 0, validityDays),
	}
}

// GeneratePair creates a fresh P-256 key and self-signed certificate.
func GeneratePair(opts GenerateOptions) (*Pair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: generate key: %w", err)
	}
	return generatePairWithKey(key, opts)
}

// RenewCertSameKey creates a new self-signed certificate for the existing key,
// keeping the SPKI pin stable (the default renewal mode).
func RenewCertSameKey(pair *Pair, opts GenerateOptions) (*Pair, error) {
	// meshctl writes PKCS#8, while the Go generator writes SEC1.
	current, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: read existing pair: %w", err)
	}
	key, ok := current.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("tlsmgr: expected a P-256 key")
	}
	return generatePairWithKey(key, opts)
}

func generatePairWithKey(key *ecdsa.PrivateKey, opts GenerateOptions) (*Pair, error) {
	if opts.CommonName == "" {
		opts.CommonName = "ownmesh-egress"
	}
	if opts.NotBefore.IsZero() {
		opts.NotBefore = time.Now().Add(-5 * time.Minute)
	}
	if opts.NotAfter.IsZero() || !opts.NotAfter.After(opts.NotBefore) {
		opts.NotAfter = opts.NotBefore.AddDate(0, 0, 365)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: serial: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: marshal SPKI: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.CommonName, Organization: []string{"OwnMesh egress"}},
		NotBefore:             opts.NotBefore,
		NotAfter:              opts.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), opts.DNSNames...),
		IPAddresses:           append([]net.IP(nil), opts.IPAddresses...),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: parse generated certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: marshal key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return &Pair{
		CertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		Cert:      cert,
		SPKIDER:   spki,
		Pin:       base64.RawURLEncoding.EncodeToString(sum[:]),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
	}, nil
}

// PinFromCertPEM computes the canonical unpadded base64url SHA-256 SPKI pin.
func PinFromCertPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("tlsmgr: invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("tlsmgr: parse certificate: %w", err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// LoadPair reads and cross-checks a certificate/key pair from disk.
func LoadPair(certPath, keyPath string) (*Pair, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: read cert %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: read key %s: %w", keyPath, err)
	}
	return ParsePair(certPEM, keyPEM)
}

// ParsePair parses PEM bytes and verifies that the key matches the certificate.
func ParsePair(certPEM, keyPEM []byte) (*Pair, error) {
	tlsPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: cert/key mismatch or invalid: %w", err)
	}
	cert, err := x509.ParseCertificate(tlsPair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("tlsmgr: parse leaf certificate: %w", err)
	}
	spki := cert.RawSubjectPublicKeyInfo
	sum := sha256.Sum256(spki)
	return &Pair{
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		Cert:      cert,
		SPKIDER:   spki,
		Pin:       base64.RawURLEncoding.EncodeToString(sum[:]),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
	}, nil
}

// IsP256 reports whether the certificate public key is ECDSA P-256.
func (p *Pair) IsP256() bool {
	pub, ok := p.Cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == elliptic.P256()
}

// Paths describes one certificate directory and its file modes.
type Paths struct {
	Dir      string
	Cert     string
	Key      string
	CertMode os.FileMode
	KeyMode  os.FileMode
	DirMode  os.FileMode
	// GID >= 0 sets the group owner on the directory and files (Linux only).
	GID int
	// UID >= 0 sets the owner on the directory and files (Linux only).
	UID int
}

// DefaultPaths returns the canonical egress-tls paths.
//
//	egress-tls/            0750 ctl:ownmesh-egress
//	egress-tls/hy2/        0750 ctl:ownmesh-egress, cert 0644, key 0440
//	egress-tls/metrics/    0700 ctl:ctl,             cert 0644, key 0400
func DefaultPaths(tlsDir string, egressGID int) (hy2, metrics Paths) {
	if egressGID <= 0 {
		egressGID = -1
	}
	hy2 = Paths{
		Dir: filepath.Join(tlsDir, "hy2"), Cert: filepath.Join(tlsDir, "hy2", "cert.pem"),
		Key:      filepath.Join(tlsDir, "hy2", "key.pem"),
		CertMode: 0o644, KeyMode: 0o440, DirMode: 0o750, GID: egressGID, UID: -1,
	}
	metrics = Paths{
		Dir: filepath.Join(tlsDir, "metrics"), Cert: filepath.Join(tlsDir, "metrics", "cert.pem"),
		Key:      filepath.Join(tlsDir, "metrics", "key.pem"),
		CertMode: 0o644, KeyMode: 0o400, DirMode: 0o700, GID: -1, UID: -1,
	}
	return hy2, metrics
}

// EnsureDirs creates the TLS directory tree with enforced modes/ownership.
func EnsureDirs(tlsDir string, egressGID int) error {
	uid, gid := -1, -1
	if egressGID > 0 {
		gid = egressGID
	}
	if err := fsutil.EnsureDir(tlsDir, 0o750, uid, gid); err != nil {
		return err
	}
	if err := fsutil.EnsureDir(filepath.Join(tlsDir, "hy2"), 0o750, uid, gid); err != nil {
		return err
	}
	return fsutil.EnsureDir(filepath.Join(tlsDir, "metrics"), 0o700, -1, -1)
}

// PairSnapshot stores raw file bytes so an install can be rolled back.
type PairSnapshot struct {
	CertPEM []byte
	KeyPEM  []byte
	Existed bool
}

// InstallPair atomically replaces cert.pem and key.pem (temp+fsync+rename) and
// returns a snapshot of the previous pair for rollback.
func InstallPair(paths Paths, p *Pair) (*PairSnapshot, error) {
	if p == nil || len(p.CertPEM) == 0 || len(p.KeyPEM) == 0 {
		return nil, errors.New("tlsmgr: refusing to install empty pair")
	}
	if _, err := ParsePair(p.CertPEM, p.KeyPEM); err != nil {
		return nil, fmt.Errorf("tlsmgr: refusing to install invalid pair: %w", err)
	}
	snap := &PairSnapshot{}
	if certOld, err := os.ReadFile(paths.Cert); err == nil {
		snap.CertPEM = certOld
		snap.Existed = true
	}
	if keyOld, err := os.ReadFile(paths.Key); err == nil {
		snap.KeyPEM = keyOld
		snap.Existed = true
	}
	keyOpts := fsutil.AtomicWriteOptions{Mode: paths.KeyMode, UID: paths.UID, GID: paths.GID, SyncDir: false}
	certOpts := fsutil.AtomicWriteOptions{Mode: paths.CertMode, UID: paths.UID, GID: paths.GID, SyncDir: true}
	// Key first, then certificate: Hysteria re-reads both paths per handshake
	// and cert load fails (handshake denied) rather than accepting a stale pair.
	if err := fsutil.AtomicWrite(paths.Key, p.KeyPEM, keyOpts); err != nil {
		return nil, fmt.Errorf("tlsmgr: install key: %w", err)
	}
	if err := fsutil.AtomicWrite(paths.Cert, p.CertPEM, certOpts); err != nil {
		// Try to restore the previous key so the directory is not left with
		// a mismatched pair.
		_ = RestorePair(paths, snap)
		return nil, fmt.Errorf("tlsmgr: install cert: %w", err)
	}
	return snap, nil
}

// RestorePair writes a snapshot back (used when proxy reload fails).
func RestorePair(paths Paths, snap *PairSnapshot) error {
	if snap == nil || !snap.Existed || len(snap.CertPEM) == 0 || len(snap.KeyPEM) == 0 {
		return errors.New("tlsmgr: no previous pair to restore")
	}
	if _, err := ParsePair(snap.CertPEM, snap.KeyPEM); err != nil {
		return fmt.Errorf("tlsmgr: previous pair is invalid: %w", err)
	}
	if err := fsutil.AtomicWrite(paths.Key, snap.KeyPEM, fsutil.AtomicWriteOptions{Mode: paths.KeyMode, UID: paths.UID, GID: paths.GID, SyncDir: false}); err != nil {
		return fmt.Errorf("tlsmgr: restore key: %w", err)
	}
	if err := fsutil.AtomicWrite(paths.Cert, snap.CertPEM, fsutil.AtomicWriteOptions{Mode: paths.CertMode, UID: paths.UID, GID: paths.GID, SyncDir: true}); err != nil {
		return fmt.Errorf("tlsmgr: restore cert: %w", err)
	}
	return nil
}

// EnsureInitial loads existing pairs or generates 365-day self-signed pairs
// when missing, incomplete or unparsable. It returns the current pairs and
// whether either was (re)generated.
func EnsureInitial(tlsDir string, egressGID int, validityDays int, now time.Time, certDNSNames []string, metricsIPs []net.IP) (hy2, metrics *Pair, generated bool, err error) {
	if validityDays <= 0 {
		validityDays = 365
	}
	if err := EnsureDirs(tlsDir, egressGID); err != nil {
		return nil, nil, false, err
	}
	hy2Paths, metricsPaths := DefaultPaths(tlsDir, egressGID)

	loadOrCreate := func(paths Paths, cn string, dns []string, ips []net.IP) (*Pair, bool, error) {
		if p, lerr := LoadPair(paths.Cert, paths.Key); lerr == nil {
			if !p.IsP256() {
				return nil, false, fmt.Errorf("tlsmgr: existing %s pair is not P-256", paths.Dir)
			}
			if p.NotAfter.After(now) {
				// Bootstrap precedes Headscale address adoption. Bind the
				// metrics leaf to the actual IPs without changing its pin.
				for _, ip := range ips {
					if p.Cert.VerifyHostname(ip.String()) != nil {
						opts := DefaultOptions(cn, dns, validityDays, now)
						opts.IPAddresses = ips
						renewed, err := RenewCertSameKey(p, opts)
						if err != nil {
							return nil, false, err
						}
						if _, err := InstallPair(paths, renewed); err != nil {
							return nil, false, err
						}
						return renewed, true, nil
					}
				}
				return p, false, nil
			}
		}
		opts := DefaultOptions(cn, dns, validityDays, now)
		opts.IPAddresses = ips
		p, gerr := GeneratePair(opts)
		if gerr != nil {
			return nil, false, gerr
		}
		if _, ierr := InstallPair(paths, p); ierr != nil {
			return nil, false, ierr
		}
		return p, true, nil
	}

	hy2, hy2Gen, err := loadOrCreate(hy2Paths, "ownmesh-egress-hy2", certDNSNames, nil)
	if err != nil {
		return nil, nil, false, fmt.Errorf("hy2 pair: %w", err)
	}
	metrics, metricsGen, err := loadOrCreate(metricsPaths, "ownmesh-egress-metrics", []string{"localhost"}, metricsIPs)
	if err != nil {
		return nil, nil, false, fmt.Errorf("metrics pair: %w", err)
	}
	return hy2, metrics, hy2Gen || metricsGen, nil
}
