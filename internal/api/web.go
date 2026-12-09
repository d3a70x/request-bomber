package api

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	"request-bomber/internal/config"
)

//go:embed web/*
var webAssets embed.FS

var webTemplates = template.Must(template.ParseFS(webAssets, "web/login.html", "web/dashboard.html"))

type dashboardData struct {
	CSRF                    string
	DefaultIntervalMS       int
	DefaultParallelRequests int
	DefaultExpectedRequests int
	MinIntervalMS           int
	MaxIntervalMS           int
	MaxParallelRequests     int
	MaxRequests             int
	MaxRequestsPerSecond    float64
	ExecutionDurationMS     int
	WarmupDelayMS           int
}

func makeDashboardData(csrf string, limits config.Limits) dashboardData {
	minInterval := int((limits.MinInterval + time.Millisecond - 1) / time.Millisecond)
	if minInterval < 1 {
		minInterval = 10
	}
	maxParallel := limits.MaxConcurrency
	if maxParallel < 1 {
		maxParallel = 64
	}
	maxRequests := min(limits.MaxRequests, limits.MaxExecutionRequests)
	if maxRequests < 1 {
		maxRequests = 10000
	}
	maxRate := limits.MaxRequestsPerSecond
	if maxRate <= 0 {
		maxRate = 1000
	}
	defaultInterval := max(300, minInterval)
	rateInterval := int(1000 / maxRate)
	if float64(rateInterval)*maxRate < 1000 {
		rateInterval++
	}
	rateInterval = min(rateInterval, 60000)
	defaultInterval = min(60000, max(defaultInterval, rateInterval))
	defaultParallel := min(10, maxParallel)
	rateParallel := int(maxRate * float64(defaultInterval) / 1000)
	if rateParallel >= 1 {
		defaultParallel = min(defaultParallel, rateParallel)
	}
	defaultBatches := (7000-1)/defaultInterval + 1
	if defaultBatches*defaultParallel > maxRequests {
		parallelLimit := maxRequests / defaultBatches
		if parallelLimit > 0 {
			defaultParallel = min(defaultParallel, parallelLimit)
		} else {
			defaultParallel = 1
			defaultInterval = max(defaultInterval, (7000-1)/maxRequests+1)
			defaultInterval = min(defaultInterval, 60000)
			defaultBatches = (7000-1)/defaultInterval + 1
		}
	}
	return dashboardData{
		CSRF:                    csrf,
		DefaultIntervalMS:       defaultInterval,
		DefaultParallelRequests: defaultParallel,
		DefaultExpectedRequests: defaultBatches * defaultParallel,
		MinIntervalMS:           minInterval,
		MaxIntervalMS:           60000,
		MaxParallelRequests:     maxParallel,
		MaxRequests:             maxRequests,
		MaxRequestsPerSecond:    maxRate,
		ExecutionDurationMS:     7000,
		WarmupDelayMS:           5000,
	}
}

func webFiles() http.Handler {
	files, err := fs.Sub(webAssets, "web")
	if err != nil {
		panic(err)
	}
	return http.StripPrefix("/assets/", http.FileServer(http.FS(files)))
}

func renderTemplate(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := webTemplates.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "page rendering failed", http.StatusInternalServerError)
	}
}
