package webevidence

import (
	"testing"
	"time"
)

func TestBrowserCapabilityTimeoutHierarchy(t *testing.T) {
	if ChromeIsolationCheckTimeout != 5*time.Second {
		t.Fatalf("ChromeIsolationCheckTimeout = %s, want 5s", ChromeIsolationCheckTimeout)
	}
	if ChromeRendererCapabilityTimeout != 6*time.Second {
		t.Fatalf("ChromeRendererCapabilityTimeout = %s, want 6s", ChromeRendererCapabilityTimeout)
	}
	if ChromeHelperCapabilityTimeout != 8*time.Second {
		t.Fatalf("ChromeHelperCapabilityTimeout = %s, want 8s", ChromeHelperCapabilityTimeout)
	}
	if ChromeRendererCapabilityTimeout <= ChromeIsolationCheckTimeout {
		t.Fatalf("ChromeRendererCapabilityTimeout (%s) must exceed ChromeIsolationCheckTimeout (%s)", ChromeRendererCapabilityTimeout, ChromeIsolationCheckTimeout)
	}
	if ChromeHelperCapabilityTimeout <= ChromeRendererCapabilityTimeout {
		t.Fatalf("ChromeHelperCapabilityTimeout (%s) must exceed ChromeRendererCapabilityTimeout (%s)", ChromeHelperCapabilityTimeout, ChromeRendererCapabilityTimeout)
	}
	if ObscuraRendererCapabilityTimeout <= ObscuraIsolationCheckTimeout {
		t.Fatalf("ObscuraRendererCapabilityTimeout (%s) must exceed ObscuraIsolationCheckTimeout (%s)", ObscuraRendererCapabilityTimeout, ObscuraIsolationCheckTimeout)
	}
	minCombined := ChromeRendererCapabilityTimeout + ObscuraRendererCapabilityTimeout + time.Second
	if ObscuraHelperCapabilityTimeout < minCombined {
		t.Fatalf("ObscuraHelperCapabilityTimeout (%s) < Chrome (%s) + Obscura (%s) + 1s (%s)", ObscuraHelperCapabilityTimeout, ChromeRendererCapabilityTimeout, ObscuraRendererCapabilityTimeout, minCombined)
	}
}
