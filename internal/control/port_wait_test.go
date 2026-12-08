package control

import (
	"encoding/json"
	"testing"
)

func TestPortWaitSettingsAndFrozenSeeds(t *testing.T) {
	t.Setenv("SCAN_PORT_RATE_PPS", "")
	t.Setenv("SCAN_PORT_SHARD_MAX", "")
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "")
	for _, tc := range []struct {
		raw           string
		wait, maximum int
	}{
		{"", 5, 12}, {"2", 2, 12}, {"30", 30, 12}, {"1", 5, 12}, {"31", 5, 12}, {"bad", 5, 12},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Setenv("SCAN_PORT_WAIT_SECONDS", tc.raw)
			rate, maximum := portScanSettings()
			if rate != 20000 || maximum != tc.maximum || portWaitSeconds() != tc.wait {
				t.Fatal(rate, maximum, portWaitSeconds())
			}
			// Seeds only: the target guard rejects documentation address blocks.
			seeds, err := buildTaskSeeds([]string{"93.184.216.1"}, []string{"port"}, false)
			if err != nil {
				t.Fatal(err)
			}
			seeds = shardPortSeeds(seeds, 1)
			raw, _ := json.Marshal(seeds[0].payload)
			var payload struct {
				Rate  int    `json:"rate_pps"`
				Wait  int    `json:"wait_seconds"`
				Ports string `json:"ports"`
			}
			if json.Unmarshal(raw, &payload) != nil || payload.Rate != 20000 || payload.Wait != tc.wait || payload.Ports != "1-65535" {
				t.Fatal(string(raw))
			}
			if (180-tc.wait-30)*rate/(2*65535) < maximum {
				t.Fatal("shard exceeds execution budget")
			}
			tuning := tunePortBatch([]batchCostSample{{1, float64(tc.wait + 23), false}}, maximum)
			if tuning.FixedSeconds != float64(tc.wait) || tuning.VariableSecondsPerItem != 23 {
				t.Fatal(tuning)
			}
		})
	}
}
