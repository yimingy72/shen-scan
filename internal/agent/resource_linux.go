//go:build linux

package agent

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const toolRSSSupported = true

const memoryPressurePauseAvg10 = 2.0

type resourceSampler struct {
	memoryRefreshMu                                  sync.Mutex
	mu                                               sync.Mutex
	tools                                            toolTracker
	readMeminfo                                      func() ([]byte, error) // nil reads /proc/meminfo; tests may gate the read.
	readMemoryPressure                               func() ([]byte, error)
	memoryFullAvg10                                  float64
	memoryPressureKnown                              bool
	memoryReadStarted                                time.Time
	memoryUpdated                                    chan struct{}
	memorySampled                                    bool
	lastTotal, lastIdle                              uint64
	cpu, peakCPU                                     float64
	memoryTotal, memoryAvailable, minMemoryAvailable float64
	agentRSS, peakAgentRSS                           float64
	cpuKnown, memoryKnown, agentKnown                bool
}

// Reclamation has already reaped the children. Read memory and PSI immediately
// without waiting for the periodic CPU/tool sampler or publishing a CPU spike
// from two samples only milliseconds apart. Serialize demand reads, and retain
// the timestamp fence against an older periodic read completing afterwards.
func (s *resourceSampler) refreshMemory(ctx context.Context) error {
	s.memoryRefreshMu.Lock()
	defer s.memoryRefreshMu.Unlock()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	read := s.readMeminfo
	if read == nil {
		read = func() ([]byte, error) { return os.ReadFile("/proc/meminfo") }
	}
	readPressure := s.readMemoryPressure
	if readPressure == nil {
		readPressure = func() ([]byte, error) { return os.ReadFile("/proc/pressure/memory") }
	}
	started := time.Now()
	mem, err := read()
	pressure, pressureErr := readPressure()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !started.Before(s.memoryReadStarted) {
		s.memoryPressureKnown = false
		if pressureErr == nil {
			s.memoryFullAvg10, s.memoryPressureKnown = parseMemoryFullAvg10(string(pressure))
		}
	}
	s.updateMemorySampleLocked(started, mem, err)
	return context.Cause(ctx)
}

func newResourceSampler() *resourceSampler { return &resourceSampler{} }
func (s *resourceSampler) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		s.sample()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *resourceSampler) sample() {
	stat, statErr := os.ReadFile("/proc/stat")
	read := s.readMeminfo
	if read == nil {
		read = func() ([]byte, error) { return os.ReadFile("/proc/meminfo") }
	}
	memoryStarted := time.Now()
	mem, memErr := read()
	readPressure := s.readMemoryPressure
	if readPressure == nil {
		readPressure = func() ([]byte, error) { return os.ReadFile("/proc/pressure/memory") }
	}
	pressure, pressureErr := readPressure()
	agentRSS, agentKnown := readRSSMiB("/proc/self/status")
	s.mu.Lock()
	s.cpuKnown = false
	if statErr == nil {
		line, _, _ := strings.Cut(string(stat), "\n")
		if total, idle, ok := parseCPUTotals(line); ok {
			if s.lastTotal != 0 && total > s.lastTotal && idle >= s.lastIdle && idle-s.lastIdle <= total-s.lastTotal {
				s.cpu = 100 * float64(total-s.lastTotal-(idle-s.lastIdle)) / float64(total-s.lastTotal)
				s.cpuKnown = true
				if s.cpu > s.peakCPU {
					s.peakCPU = s.cpu
				}
			}
			s.lastTotal, s.lastIdle = total, idle
		}
	}
	if !memoryStarted.Before(s.memoryReadStarted) {
		s.memoryPressureKnown = false
		if pressureErr == nil {
			s.memoryFullAvg10, s.memoryPressureKnown = parseMemoryFullAvg10(string(pressure))
		}
	}
	s.updateMemorySampleLocked(memoryStarted, mem, memErr)
	s.agentKnown = agentKnown
	if agentKnown {
		s.agentRSS = agentRSS
		if agentRSS > s.peakAgentRSS {
			s.peakAgentRSS = agentRSS
		}
	}
	s.mu.Unlock()
	s.tools.metrics() // Preserve sampled peaks even between heartbeats.
}

// Also publish failed/unknown reads: they follow the existing unknown-memory
// admission policy rather than stranding a waiter. Reject late older samples.
func (s *resourceSampler) updateMemorySampleLocked(started time.Time, mem []byte, err error) {
	if started.Before(s.memoryReadStarted) {
		return
	}
	s.memoryReadStarted = started
	s.memoryKnown = false
	if err == nil {
		total, available := parseMemoryKiB(string(mem))
		if total > 0 {
			s.memoryKnown = true
			s.memoryTotal, s.memoryAvailable = kibToMiB(total), kibToMiB(available)
			if !s.memorySampled || s.memoryAvailable < s.minMemoryAvailable {
				s.minMemoryAvailable = s.memoryAvailable
			}
			s.memorySampled = true
		}
	}
	if s.memoryUpdated != nil {
		close(s.memoryUpdated)
		s.memoryUpdated = nil
	}
}

func (s *resourceSampler) waitForMemorySample(ctx context.Context, after time.Time) error {
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		s.mu.Lock()
		if s.memoryReadStarted.After(after) {
			s.mu.Unlock()
			return nil
		}
		if s.memoryUpdated == nil {
			s.memoryUpdated = make(chan struct{})
		}
		updated := s.memoryUpdated
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-updated:
		}
	}
}

func (s *resourceSampler) memorySampleAfter(after time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryReadStarted.After(after)
}

func (s *resourceSampler) memoryUnderPressure() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Ignore the slow decay tail after a short burst, but pause new work during
	// sustained full-memory stalls. Execution and heartbeats continue.
	return s.memoryPressureKnown && s.memoryFullAvg10 >= memoryPressurePauseAvg10
}

func parseMemoryFullAvg10(raw string) (float64, bool) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "full" {
			continue
		}
		for _, field := range fields[1:] {
			if value, ok := strings.CutPrefix(field, "avg10="); ok {
				full, err := strconv.ParseFloat(value, 64)
				return full, err == nil && full >= 0 && full <= 100
			}
		}
	}
	return 0, false
}

func readRSSMiB(path string) (float64, bool) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	if !strings.Contains(string(contents), "VmRSS:") {
		return 0, false
	}
	_, rss := parseMemoryKiB(string(contents))
	return kibToMiB(rss), true
}
func (s *resourceSampler) metrics() map[string]any {
	result := s.tools.metrics()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cpuKnown {
		result["cpu_percent"] = s.cpu
		result["peak_cpu_percent"] = s.peakCPU
	}
	if s.memoryKnown {
		result["mem_total_mib"] = s.memoryTotal
		result["mem_available_mib"] = s.memoryAvailable
		result["min_mem_available_mib"] = s.minMemoryAvailable
	}
	if s.agentKnown {
		result["agent_rss_mib"] = s.agentRSS
		result["peak_agent_rss_mib"] = s.peakAgentRSS
	}
	return result
}

// Start time and RSS come from one stat read, so PID reuse cannot splice a new
// process's memory onto the old identity. Exited/zombie children consume no RSS.
func readToolProcess(pid int) toolProcessSample {
	contents, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if os.IsNotExist(err) {
		return toolProcessSample{}
	}
	if err != nil {
		return toolProcessSample{alive: true}
	}
	return parseToolProcessStat(string(contents), os.Getpagesize())
}
func parseToolProcessStat(contents string, pageSize int) toolProcessSample {
	end := strings.LastIndex(contents, ")")
	if end < 0 {
		return toolProcessSample{alive: true}
	}
	fields := strings.Fields(contents[end+1:])
	if len(fields) < 22 {
		return toolProcessSample{alive: true}
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return toolProcessSample{}
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return toolProcessSample{alive: true}
	}
	sample := toolProcessSample{alive: true, identityKnown: true, identity: start}
	user, ue := strconv.ParseUint(fields[11], 10, 64)
	system, se := strconv.ParseUint(fields[12], 10, 64)
	if ue == nil && se == nil {
		sample.cpuTicks = user + system
		sample.cpuKnown = true
	}
	pages, err := strconv.ParseUint(fields[21], 10, 64)
	if err == nil && pageSize > 0 {
		sample.rssKnown = true
		sample.rssMiB = float64(pages) * float64(pageSize) / (1024 * 1024)
	}
	return sample
}

// Include Chromium and renderer descendants, not just the small Go helper.
func readBrowserProcessTree(pid int) toolProcessSample {
	root := readToolProcess(pid)
	if !root.alive {
		return root
	}
	pending := []int{pid}
	seen := map[int]bool{pid: true}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", current, current))
		if err != nil {
			if !os.IsNotExist(err) {
				root.rssKnown = false
				root.cpuKnown = false
			}
			continue
		}
		for _, field := range strings.Fields(string(raw)) {
			child, err := strconv.Atoi(field)
			if err != nil || seen[child] {
				continue
			}
			if len(seen) >= 4096 {
				root.rssKnown = false
				root.cpuKnown = false
				return root
			}
			seen[child] = true
			sample := readToolProcess(child)
			if !sample.alive {
				continue
			}
			root.rssKnown = root.rssKnown && sample.rssKnown
			root.cpuKnown = root.cpuKnown && sample.cpuKnown
			root.rssMiB += sample.rssMiB
			root.cpuTicks += sample.cpuTicks
			pending = append(pending, child)
		}
	}
	return root
}
