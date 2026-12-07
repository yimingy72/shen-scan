package webevidence

import (
	"encoding/json"
	"testing"
)

func TestFrozenPassiveMatcherProfile(t *testing.T) {
	old := `{"fingerprint_mode":"fast-v1","passive":true,"active":true,"js_dom":false,"screenshot":false}`
	var options WebScanOptions
	if err := json.Unmarshal([]byte(old), &options); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(options)
	if err != nil || string(raw) != old || SHA256(raw) != SHA256([]byte(old)) {
		t.Fatal("historical selection serialization changed")
	}
	if !ValidPassiveMatcherProfile("") || !ValidPassiveMatcherProfile(PassiveIRProfile) || ValidPassiveMatcherProfile("unknown") {
		t.Fatal("invalid profile admission")
	}
	options.PassiveMatcherProfile = PassiveIRProfile
	raw, _ = json.Marshal(options)
	if SHA256(raw) == SHA256([]byte(old)) {
		t.Fatal("new profile not bound by selection hash")
	}
}
