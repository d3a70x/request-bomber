//go:build !linux

package main

import rmetrics "runtime/metrics"

func processUserCPUSeconds() float64 {
	sample := []rmetrics.Sample{{Name: "/cpu/classes/user:cpu-seconds"}}
	rmetrics.Read(sample)
	if sample[0].Value.Kind() != rmetrics.KindFloat64 {
		return 0
	}
	return sample[0].Value.Float64()
}
