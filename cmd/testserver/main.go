// testserver starts a local HTTP and TLS test target used for development and
// benchmarks. Its default listeners are loopback-only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type sample struct {
	ReceivedAt    time.Time `json:"received_at"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Protocol      string    `json:"protocol"`
	RemoteAddress string    `json:"remote_address"`
	Status        int       `json:"status"`
	RequestBytes  int       `json:"request_bytes"`
	ResponseAt    time.Time `json:"response_at"`
}
type stats struct {
	mu                             sync.Mutex
	requests                       []sample
	opened, closed, tlsConnections int
	remotes                        map[string]bool
	active                         atomic.Int64
	maxActive                      atomic.Int64
	tlsHandshakes                  atomic.Int64
}

func (s *stats) snapshot() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"requests": append([]sample(nil), s.requests...), "request_count": len(s.requests), "tcp_connections_opened": s.opened, "tcp_connections_closed": s.closed, "tls_handshakes": s.tlsHandshakes.Load(), "tls_connections_used_by_requests": s.tlsConnections, "active_requests": s.active.Load(), "max_concurrent_requests": s.maxActive.Load()}
}
func main() {
	var httpAddr, httpsAddr, certPath, keyPath, delayText, expectMethod, expectBody string
	var expectedHeaders stringList
	flag.StringVar(&httpAddr, "http-addr", "127.0.0.1:8090", "HTTP listener address")
	flag.StringVar(&httpsAddr, "https-addr", "127.0.0.1:8443", "HTTPS listener address; set empty to disable")
	flag.StringVar(&certPath, "cert", "", "TLS certificate PEM file")
	flag.StringVar(&keyPath, "key", "", "TLS key PEM file")
	flag.StringVar(&delayText, "delay", "0ms", "delay added to request responses")
	flag.StringVar(&expectMethod, "expect-method", "", "expected request method")
	flag.StringVar(&expectBody, "expect-body", "", "expected exact request body; empty disables the check")
	flag.Var(&expectedHeaders, "expect-header", "required header in name=value form; repeatable")
	flag.Parse()
	delay, err := time.ParseDuration(delayText)
	if err != nil || delay < 0 {
		log.Fatal("invalid --delay")
	}
	state := &stats{remotes: make(map[string]bool)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state.snapshot())
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		state.requests = nil
		state.opened = 0
		state.closed = 0
		state.tlsConnections = 0
		state.remotes = make(map[string]bool)
		state.tlsHandshakes.Store(0)
		state.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		received := time.Now()
		active := state.active.Add(1)
		defer state.active.Add(-1)
		updateMax(&state.maxActive, active)
		body, readErr := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
		if len(body) > 1<<20 {
			readErr = fmt.Errorf("body too large")
		}
		status := http.StatusOK
		if readErr != nil {
			status = http.StatusBadRequest
		} else if expectMethod != "" && r.Method != expectMethod {
			status = http.StatusMethodNotAllowed
		} else if expectBody != "" && string(body) != expectBody {
			status = http.StatusUnprocessableEntity
		} else {
			for _, h := range expectedHeaders {
				k, v, ok := strings.Cut(h, "=")
				if !ok || r.Header.Get(k) != v {
					status = http.StatusUnprocessableEntity
					break
				}
			}
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":%t,\"method\":%q,\"protocol\":%q,\"bytes\":%d}\n", status == http.StatusOK, r.Method, r.Proto, len(body))
		state.mu.Lock()
		if r.TLS != nil && !state.remotes[r.RemoteAddr] {
			state.remotes[r.RemoteAddr] = true
			state.tlsConnections++
		}
		state.requests = append(state.requests, sample{ReceivedAt: received, Method: r.Method, Path: r.URL.RequestURI(), Protocol: r.Proto, RemoteAddress: r.RemoteAddr, Status: status, RequestBytes: len(body), ResponseAt: time.Now()})
		state.mu.Unlock()
	})
	servers := make([]*http.Server, 0, 2)
	serve := func(label, addr string, tlsMode bool) {
		if addr == "" {
			return
		}
		srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 2 * time.Minute, IdleTimeout: 90 * time.Second, ConnState: func(_ net.Conn, cs http.ConnState) {
			state.mu.Lock()
			switch cs {
			case http.StateNew:
				state.opened++
			case http.StateClosed:
				state.closed++
			}
			state.mu.Unlock()
		}}
		if tlsMode {
			cert, key := certPath, keyPath
			if cert == "" || key == "" {
				var e error
				cert, key, e = writeDevelopmentCertificate()
				if e != nil {
					log.Fatalf("create test certificate: %v", e)
				}
			}
			pair, e := tls.LoadX509KeyPair(cert, key)
			if e != nil {
				log.Fatalf("load TLS certificate: %v", e)
			}
			srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}, VerifyConnection: func(tls.ConnectionState) error { state.tlsHandshakes.Add(1); return nil }}
		}
		servers = append(servers, srv)
		go func() {
			log.Printf("%s listening on %s", label, addr)
			var e error
			if tlsMode {
				e = srv.ListenAndServeTLS("", "")
			} else {
				e = srv.ListenAndServe()
			}
			if e != nil && e != http.ErrServerClosed {
				log.Fatalf("%s server: %v", label, e)
			}
		}()
	}
	serve("HTTP", httpAddr, false)
	serve("HTTPS (HTTP/2 + HTTP/1.1)", httpsAddr, true)
	if len(servers) == 0 {
		log.Fatal("at least one listener is required")
	}
	select {}
}
func updateMax(maxValue *atomic.Int64, value int64) {
	for {
		old := maxValue.Load()
		if value <= old {
			return
		}
		if maxValue.CompareAndSwap(old, value) {
			return
		}
	}
}
func writeDevelopmentCertificate() (string, string, error) {
	dir, err := os.MkdirTemp("", "request-engine-testcert-")
	if err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost test root"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certFile := filepath.Join(dir, "localhost-cert.pem")
	keyFile := filepath.Join(dir, "localhost-key.pem")
	if err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return "", "", err
	}
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return "", "", err
	}
	log.Printf("development CA certificate written to %s (trust this file with request-engine --ca-file)", certFile)
	return certFile, keyFile, nil
}
