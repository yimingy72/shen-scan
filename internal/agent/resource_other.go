//go:build !linux

package agent

import (
	"context"
	"time"
)

const toolRSSSupported = false

type resourceSampler struct{ tools toolTracker }

func newResourceSampler() *resourceSampler         { return &resourceSampler{} }
func (s *resourceSampler) run(ctx context.Context) { <-ctx.Done() }
func (s *resourceSampler) metrics() map[string]any { return s.tools.metrics() }

// These platforms have no memory samples, so memory-triggered reclamation is
// unreachable. Keep the same unknown-memory policy if called nonetheless.
func (s *resourceSampler) waitForMemorySample(ctx context.Context, _ time.Time) error {
	return context.Cause(ctx)
}

func (s *resourceSampler) memorySampleAfter(time.Time) bool { return true }

func (s *resourceSampler) refreshMemory(ctx context.Context) error { return context.Cause(ctx) }

func (s *resourceSampler) memoryUnderPressure() bool { return false }

// Counts follow direct child Start/Wait lifetimes. No unavailable RSS is invented.
func readToolProcess(int) toolProcessSample { return toolProcessSample{alive: true} }

func readBrowserProcessTree(pid int) toolProcessSample { return readToolProcess(pid) }
