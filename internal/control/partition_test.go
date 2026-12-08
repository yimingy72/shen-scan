package control

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
)

func TestAdaptiveShardsPreserveTargets(t *testing.T) {
	t.Setenv("SCAN_PORT_WAIT_SECONDS", "")
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "")
	t.Setenv("SCAN_PORT_RATE_PPS", "")
	t.Setenv("SCAN_PORT_SHARD_MAX", "")
	for _, total := range []int{256, 1000} {
		var seeds []taskSeed
		for i := 0; i < total; i++ {
			// Planning only; production target admission is tested separately.
			ip := netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", i/256, i%256))
			seeds = append(seeds, seedsForAddress(ip, true, true, fmt.Sprint(i))...)
		}
		seeds = append(seeds, seeds[0])
		for _, nodes := range []int{1, 5, 15, 30} {
			shards := shardPortSeeds(seeds, nodes)
			if len(shards) < nodes || len(shards)%nodes != 0 {
				t.Fatalf("%d IPs/%d nodes: %d shards", total, nodes, len(shards))
			}
			seen := map[string]bool{}
			previous := netip.Addr{}
			smallest, largest := total, 0
			for _, seed := range shards {
				raw, _ := json.Marshal(seed.payload)
				var p struct {
					Targets   []string
					Ports     string
					Rate      int  `json:"rate_pps"`
					Wait      int  `json:"wait_seconds"`
					Timeout   int  `json:"timeout_seconds"`
					Execution int  `json:"execution_timeout_seconds"`
					HTTP      bool `json:"http_enabled"`
				}
				if err := json.Unmarshal(raw, &p); err != nil {
					t.Fatal(err)
				}
				smallest, largest = min(smallest, len(p.Targets)), max(largest, len(p.Targets))
				if p.Ports != "1-65535" || p.Rate != 20000 || p.Wait != 5 || !p.HTTP || p.Timeout < portShardTimeout(len(p.Targets), p.Rate, p.Wait) || p.Execution < p.Timeout+30 {
					t.Fatalf("lost coverage/budget: %+v", p)
				}
				for _, ip := range p.Targets {
					addr := netip.MustParseAddr(ip)
					if seen[ip] || previous.IsValid() && previous.Compare(addr) >= 0 {
						t.Fatalf("overlapping/unordered IP %s", ip)
					}
					seen[ip], previous = true, addr
				}
				if _, err := observationTarget("port", raw, p.Targets[0], &Observation{Kind: "port", IP: "203.0.113.1", Port: 80}); err == nil {
					t.Fatal("out-of-shard result accepted")
				}
			}
			if len(seen) != total || largest-smallest > 1 {
				t.Fatalf("missing/unbalanced partition: %d/%d %d..%d", len(seen), total, smallest, largest)
			}
		}
	}
}

func TestPortShardsBoundLargeRanges(t *testing.T) {
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "20000")
	for _, tc := range []struct{ targets, workers, shards int }{{256, 1, 4}, {256, 5, 5}, {65536, 30, 900}} {
		t.Run(fmt.Sprintf("%d-IPs-%d-nodes", tc.targets, tc.workers), func(t *testing.T) {
			targets := make([]string, tc.targets)
			for i := range targets {
				targets[i] = fmt.Sprintf("198.18.%d.%d", i/256, i%256)
			}
			seeds := []taskSeed{{typeName: "port", payload: map[string]any{"targets": targets, "rate_pps": 20000, "wait_seconds": 5, "http_enabled": true}}}
			shards := shardPortSeeds(seeds, tc.workers)
			if len(shards) != tc.shards {
				t.Fatalf("got %d blocks, want %d", len(shards), tc.shards)
			}
			seen, smallest, largest := 0, tc.targets, 0
			for _, shard := range shards {
				p := shard.payload.(map[string]any)
				ips := p["targets"].([]string)
				smallest, largest = min(smallest, len(ips)), max(largest, len(ips))
				work := (len(ips)*65535*2+19999)/20000 + 5
				if work > 500 || p["timeout_seconds"].(int) < work+30 || p["execution_timeout_seconds"].(int) < p["timeout_seconds"].(int)+30 || p["ports"] != "1-65535" || p["http_enabled"] != true {
					t.Fatalf("incomplete block budget: %+v", p)
				}
				for _, ip := range ips {
					if seen >= len(targets) || ip != targets[seen] {
						t.Fatalf("overlap or missing IP at %d: %s", seen, ip)
					}
					seen++
				}
			}
			if seen != tc.targets || largest-smallest > 1 {
				t.Fatalf("incomplete or uneven partition: %d targets, %d..%d IPs/block", seen, smallest, largest)
			}
		})
	}
}

func TestPortScanSettingsBoundShardToExecutionBudget(t *testing.T) {
	t.Setenv("SCAN_PORT_WAIT_SECONDS", "")
	tests := []struct {
		name, rate, shard string
		wantRate, wantMax int
	}{
		{name: "defaults", wantRate: 20000, wantMax: 12},
		{name: "configured test candidate", rate: "20000", shard: "8", wantRate: 20000, wantMax: 8},
		{name: "maximum", rate: "20000", shard: "16", wantRate: 20000, wantMax: 16},
		{name: "rate limits safe shard", rate: "5000", shard: "16", wantRate: 5000, wantMax: 5},
		{name: "minimum rate", rate: "1000", shard: "16", wantRate: 1000, wantMax: 1},
		{name: "invalid values use defaults", rate: "999", shard: "17", wantRate: 20000, wantMax: 12},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("SCAN_PORT_RATE_PPS", test.rate)
			t.Setenv("SCAN_PORT_SHARD_MAX", test.shard)
			rate, shardMax := portScanSettings()
			if rate != test.wantRate || shardMax != test.wantMax {
				t.Fatalf("got rate=%d shard=%d, want rate=%d shard=%d", rate, shardMax, test.wantRate, test.wantMax)
			}
		})
	}
}

func TestSmallPortRunUsesOneWavePerWorker(t *testing.T) {
	t.Setenv("SCAN_PORT_RATE_PPS", "5000")
	t.Setenv("SCAN_PORT_SHARD_MAX", "4")
	var targets []string
	for i := 1; i <= 11; i++ {
		targets = append(targets, fmt.Sprintf("93.184.217.%d", i))
	}
	seeds, err := buildTaskSeeds(targets, []string{"port"}, false)
	if err != nil {
		t.Fatal(err)
	}
	shards := shardPortSeeds(seeds, 5)
	if len(shards) != 5 {
		t.Fatalf("got %d shards, want one per worker", len(shards))
	}
	total, smallest, largest := 0, len(targets), 0
	for _, shard := range shards {
		raw, _ := json.Marshal(shard.payload)
		width := len(taskTargetKeys(raw))
		total += width
		smallest, largest = min(smallest, width), max(largest, width)
	}
	if total != len(targets) || largest-smallest > 1 || largest > 4 {
		t.Fatalf("unbalanced shards: total=%d smallest=%d largest=%d", total, smallest, largest)
	}
}

func TestDenseFingerprintPolicyRetainsPortEvidence(t *testing.T) {
	ports := make([]int, 65535)
	for i := range ports {
		ports[i] = i + 1
	}
	selected := sampleFingerprintPorts(ports, 1024)
	if len(ports) != 65535 || len(selected) != 1024 {
		t.Fatal("port evidence changed or sample size is wrong")
	}
	for _, wanted := range []int{1, 22, 80, 443, 8080, 8443, 65535} {
		found := false
		for _, p := range selected {
			found = found || p == wanted
		}
		if !found {
			t.Fatalf("missing required coverage sample %d", wanted)
		}
	}
}
