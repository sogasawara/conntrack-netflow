package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// CertReloader loads a combined HAProxy-style PEM file (certificate chain +
// private key in one file) and hot-reloads it when the file changes on disk
// or upon receiving SIGHUP.
type CertReloader struct {
	path string

	mu       sync.RWMutex
	cert     *tls.Certificate
	lastMod  time.Time
	lastSize int64
	lastHash [32]byte

	stopCh chan struct{}
	once   sync.Once
}

// NewCertReloader loads and validates the initial combined PEM certificate file.
func NewCertReloader(path string) (*CertReloader, error) {
	r := &CertReloader{
		path:   path,
		stopCh: make(chan struct{}),
	}
	if _, err := r.reload(true); err != nil {
		return nil, err
	}
	return r, nil
}

// loadCombinedPEM parses a single PEM file containing both certificate(s) and private key.
func loadCombinedPEM(path string) (*tls.Certificate, [32]byte, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("stat tls_cert %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		log.Printf("[WARN] TLS certificate file %s has permissive mode %04o; consider chmod 600 to protect the private key", path, info.Mode().Perm())
	}

	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("read tls_cert %s: %w", path, err)
	}

	pair, err := tls.X509KeyPair(pemBytes, pemBytes)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("parse combined PEM %s: %w", path, err)
	}

	if len(pair.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, [32]byte{}, nil, fmt.Errorf("parse leaf certificate %s: %w", path, err)
		}
		pair.Leaf = leaf
	}

	sum := sha256.Sum256(pemBytes)
	return &pair, sum, info, nil
}

func (r *CertReloader) reload(force bool) (bool, error) {
	if !force {
		info, err := os.Stat(r.path)
		if err != nil {
			return false, fmt.Errorf("stat tls_cert %s: %w", r.path, err)
		}
		r.mu.RLock()
		unchanged := info.ModTime().Equal(r.lastMod) && info.Size() == r.lastSize
		r.mu.RUnlock()
		if unchanged {
			return false, nil
		}
	}

	pair, sum, info, err := loadCombinedPEM(r.path)
	if err != nil {
		return false, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cert != nil && sum == r.lastHash {
		// Metadata changed (e.g. touch) but content did not.
		r.lastMod = info.ModTime()
		r.lastSize = info.Size()
		return false, nil
	}

	r.cert = pair
	r.lastMod = info.ModTime()
	r.lastSize = info.Size()
	r.lastHash = sum

	if pair.Leaf != nil {
		log.Printf("[INFO] Loaded TLS certificate %s (subject=%q, expires=%s)",
			r.path, pair.Leaf.Subject.CommonName, pair.Leaf.NotAfter.Format(time.RFC3339))
	} else {
		log.Printf("[INFO] Loaded TLS certificate %s", r.path)
	}
	return true, nil
}

// ReloadIfChanged checks disk metadata and reloads the certificate if modified.
func (r *CertReloader) ReloadIfChanged() (bool, error) {
	return r.reload(false)
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

// TLSConfig returns a hardened tls.Config backed by this reloader.
func (r *CertReloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: r.GetCertificate,
	}
}

// StartWatcher polls the certificate file on disk and listens for SIGHUP to reload.
func (r *CertReloader) StartWatcher(interval time.Duration) {
	ticker := time.NewTicker(interval)
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)

	go func() {
		defer ticker.Stop()
		defer signal.Stop(sighup)
		for {
			select {
			case <-r.stopCh:
				return
			case <-ticker.C:
				if _, err := r.reload(false); err != nil {
					log.Printf("[WARN] Failed to auto-reload TLS cert %s (keeping active cert): %v", r.path, err)
				}
			case <-sighup:
				reloaded, err := r.reload(true)
				if err != nil {
					log.Printf("[WARN] Failed to reload TLS cert %s on SIGHUP (keeping active cert): %v", r.path, err)
				} else if !reloaded {
					log.Printf("[INFO] SIGHUP received; TLS cert %s unchanged", r.path)
				}
			}
		}
	}()
}

// Stop shuts down the background certificate watcher.
func (r *CertReloader) Stop() {
	r.once.Do(func() {
		close(r.stopCh)
	})
}
