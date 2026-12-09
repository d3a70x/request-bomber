//go:build !linux

package benchmarks

import rmetrics "runtime/metrics"

func processCPUSeconds() float64 {
	sample := []rmetrics.Sample{{Name: "/cpu/classes/user:cpu-seconds"}}
	rmetrics.Read(sample)
	if sample[0].Value.Kind() != rmetrics.KindFloat64 {
		return 0
	}
	return sample[0].Value.Float64()
}
