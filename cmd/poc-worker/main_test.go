package main

import "testing"

func TestPrototypeCanOnlyUseLocalControlledFixtures(t *testing.T) {
	if !localExperimentURL("http://127.0.0.1:8080") {
		t.Fatal("rejected local fixture")
	}
	for _, target := range []string{"http://example.test:8080", "http://localhost:8080", "https://127.0.0.1:8080", "http://user@127.0.0.1:8080", "http://127.0.0.1"} {
		if localExperimentURL(target) {
			t.Fatalf("accepted unsupported prototype target %q", target)
		}
	}
}
