package control

import "testing"

func TestTaskQuotaNeedsWebAndDiscovery(t *testing.T) {
	t.Setenv("SCAN_TARGET_WEB_JOBS", "")
	t.Setenv("SCAN_PORT_RATE_PPS", "5000")
	t.Setenv("SCAN_TARGET_DISCOVERY_PPS", "")
	web := []byte(`{"endpoints":[{"ip":"192.0.2.30","port":80}]}`)
	for _, typeName := range []string{"http", "poc"} {
		needs, err := taskQuotaNeeds(typeName, web)
		if err != nil || len(needs) != 1 || needs[0].dimension != "web_jobs" || needs[0].amount != 1 || needs[0].limit != 4 {
			t.Fatalf("%s needs = %+v, %v", typeName, needs, err)
		}
	}
	service, err := taskQuotaNeeds("service", []byte(`{"endpoints":[{"ip":"192.0.2.30","port":22}]}`))
	if err != nil || len(service) != 1 || service[0].dimension != "service_jobs" || service[0].limit != 4 {
		t.Fatalf("service needs = %+v, %v", service, err)
	}
	discovery, err := taskQuotaNeeds("port", []byte(`{"targets":["192.0.2.30"],"rate_pps":5000}`))
	if err != nil || len(discovery) != 1 || discovery[0].dimension != "discovery_pps" || discovery[0].amount != 5000 || discovery[0].limit != portTargetQuota() {
		t.Fatalf("port needs = %+v, %v", discovery, err)
	}
	// The Web concurrency bound is configurable per environment and bounded.
	for value, want := range map[string]int{"8": 8, " 6 ": 6, "1": 1, "0": 4, "32": 4, "text": 4} {
		t.Setenv("SCAN_TARGET_WEB_JOBS", value)
		needs, err := taskQuotaNeeds("http", web)
		if err != nil || needs[0].limit != want {
			t.Fatalf("%q => %+v, %v", value, needs, err)
		}
	}
	// Raising Web jobs must not raise the per-target discovery allowance.
	if got := portTargetQuota(); got != 5000 {
		t.Fatalf("discovery quota changed with Web concurrency: %d", got)
	}
	if _, err := taskQuotaNeeds("http", []byte(`{}`)); err == nil {
		t.Fatal("accepted a task without a quota scope")
	}
	if _, err := taskQuotaNeeds("port", []byte(`{"targets":["192.0.2.30"]}`)); err == nil {
		t.Fatal("accepted a port task without a discovery rate")
	}
}
