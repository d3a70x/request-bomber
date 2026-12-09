// server serves the request engine API. By default it binds to loopback and
// only authorizes localhost destinations.
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"request-bomber/internal/api"
	"request-bomber/internal/config"
	"request-bomber/internal/dns"
	"request-bomber/internal/executor"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "API listen address (loopback by default)")
	hostsFlag := flag.String("allowed-hosts", "", "comma-separated exact destination host allowlist (default: localhost,127.0.0.1,::1)")
	cidrsFlag := flag.String("allowed-cidrs", "", "additional resolved destination CIDRs (default: loopback only)")
	caFile := flag.String("ca-file", "", "additional PEM root certificate file for local HTTPS testing")
	dnsTTL := flag.Duration("dns-cache-ttl", 60*time.Second, "DNS cache expiration")
	maxConcurrency := flag.Int("max-concurrency", 64, "maximum requests in flight per execution")
	maxRequests := flag.Int("max-requests", 10000, "maximum requests scheduled by one API call")
	maxRequestRate := flag.Float64("max-request-rate", 1000, "maximum average destination request rate per execution")
	minInterval := flag.Duration("min-interval", 10*time.Millisecond, "minimum allowed batch interval")
	maxDuration := flag.Duration("max-duration", 60*time.Second, "maximum scheduling duration")
	maxBodyBytes := flag.Int64("max-body-bytes", 1<<20, "maximum cURL request body size")
	maxActiveExecutions := flag.Int("max-active-executions", 8, "maximum simultaneous API executions")
	maxActivePerSession := flag.Int("max-active-executions-per-session", 2, "maximum simultaneous executions owned by one session")
	tlsCert := flag.String("tls-cert", "", "TLS certificate PEM file for HTTPS access")
	tlsKey := flag.String("tls-key", "", "TLS private key PEM file for HTTPS access")
	flag.Parse()
	limits := config.DefaultLimits()
	if *hostsFlag != "" {
		var err error
		limits.AllowedHosts, err = config.LoadAllowedHosts(*hostsFlag)
		if err != nil {
			log.Fatal(err)
		}
	} else if env := os.Getenv("REQUEST_ENGINE_ALLOWED_HOSTS"); env != "" {
		var err error
		limits.AllowedHosts, err = config.LoadAllowedHosts(env)
		if err != nil {
			log.Fatal(err)
		}
	}
	cidrs := *cidrsFlag
	if cidrs == "" {
		cidrs = os.Getenv("REQUEST_ENGINE_ALLOWED_CIDRS")
	}
	if cidrs != "" {
		parsed, err := config.LoadAllowedCIDRs(cidrs)
		if err != nil {
			log.Fatal(err)
		}
		limits.AllowedCIDRs = append(limits.AllowedCIDRs, parsed...)
	}
	if *maxConcurrency < 1 || *maxConcurrency > 512 {
		log.Fatal("--max-concurrency must be between 1 and 512")
	}
	if *maxRequests < 1 || *maxRequests > 100000 {
		log.Fatal("--max-requests must be between 1 and 100000")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("--tls-cert and --tls-key must be provided together")
	}
	if *maxRequestRate < 1.0/60.0 || *minInterval < time.Millisecond || *minInterval > time.Minute || *maxDuration < 7*time.Second || *maxBodyBytes < 1 || *maxActiveExecutions < 1 || *maxActiveExecutions > 128 || *maxActivePerSession < 1 || *maxActivePerSession > 128 {
		log.Fatal("invalid limits: rates and body size must be positive, min-interval must be 1ms to 60s, max-duration at least 7s, and active execution limits 1 to 128")
	}
	limits.MaxConcurrency = *maxConcurrency
	limits.MaxRequests = *maxRequests
	limits.MaxExecutionRequests = *maxRequests
	limits.MaxRequestsPerSecond = *maxRequestRate
	limits.MinInterval = *minInterval
	limits.MaxDuration = *maxDuration
	limits.MaxBodyBytes = *maxBodyBytes
	if *dnsTTL <= 0 {
		log.Fatal("--dns-cache-ttl must be positive")
	}
	limits.DNSCacheTTL = *dnsTTL
	var roots *x509.CertPool
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatalf("read CA file: %v", err)
		}
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			log.Fatal("CA file contains no certificates")
		}
	}
	cache := dns.NewCache(limits.DNSCacheTTL, nil)
	engine := &executor.Executor{Limits: limits, Cache: cache, TLSRootCAs: roots}
	secureCookies := false
	if configured := os.Getenv("REQUEST_ENGINE_COOKIE_SECURE"); configured != "" {
		var err error
		secureCookies, err = strconv.ParseBool(configured)
		if err != nil {
			log.Fatal("REQUEST_ENGINE_COOKIE_SECURE must be true or false")
		}
	}
	adminAuth, err := api.NewAuthManager(os.Getenv("REQUEST_ENGINE_ADMIN_USERNAME"), os.Getenv("REQUEST_ENGINE_ADMIN_PASSWORD"), secureCookies)
	if err != nil {
		log.Fatalf("initialize administrator credentials: %v", err)
	}
	application := &api.Server{Executor: engine, Auth: adminAuth, MaxConcurrentExecutions: *maxActiveExecutions, MaxConcurrentExecutionsPerSession: *maxActivePerSession}
	handler := application.Handler()
	srv := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen on %s: %v", *addr, err)
	}
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	log.Printf("request engine listening on %s://%s (authorized hosts: %s)", scheme, listener.Addr(), strings.Join(sortedHosts(limits.AllowedHosts), ","))
	serveErr := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			serveErr <- srv.ServeTLS(listener, *tlsCert, *tlsKey)
			return
		}
		serveErr <- srv.Serve(listener)
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
		application.Shutdown()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Printf("shutdown: %v", err)
		}
		application.Wait()
	case err := <-serveErr:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(fmt.Errorf("API server failed: %w", err))
		}
	}
}
func sortedHosts(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
