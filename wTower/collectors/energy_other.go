//go:build !windows && !linux && !darwin

// Fallback for the remaining Unixes: no energy sampler (the vitals battery
// collector still runs its portable path there), so the collector simply
// publishes nothing and /api/energy reports available=false.
package collectors

func (c *EnergyCollector) samplePlatform(_ float64) *EnergySample { return nil }
