package agent

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const defaultDNSTargetInterval = 250 * time.Millisecond

var blockedDNSSuffixes = []string{
	"localhost",
	"local",
	"internal",
	"localdomain",
	"arpa",
	"lan",
	"home",
	"corp",
	"intranet",
	"private",
	"invalid",
	"onion",
}

type dnsDomainRateLimiter struct {
	mu       sync.Mutex
	nextSend map[string]time.Time
}

func newDNSDomainRateLimiter() *dnsDomainRateLimiter {
	return &dnsDomainRateLimiter{nextSend: map[string]time.Time{}}
}

func (l *dnsDomainRateLimiter) wait(ctx context.Context, domain string, interval time.Duration) error {
	if l == nil || interval <= 0 {
		return nil
	}
	for {
		l.mu.Lock()
		now := time.Now()
		next := l.nextSend[domain]
		if !now.Before(next) {
			l.nextSend[domain] = now.Add(interval)
			l.mu.Unlock()
			return nil
		}
		delay := next.Sub(now)
		l.mu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return context.Cause(ctx)
		case <-timer.C:
		}
	}
}

var defaultDNSRateLimiter = newDNSDomainRateLimiter()

// validatePublicDNSDomain enforces that raw is a syntactically valid public
// multi-label DNS domain name and rejects bare IPs, single-label hostnames,
// localhost, and reserved/private/internal suffixes.
func validatePublicDNSDomain(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if domain == "" {
		return "", fmt.Errorf("dns domain is empty")
	}
	if strings.ContainsAny(domain, ":/?#\\@ \t\r\n") {
		return "", fmt.Errorf("dns target %q must be a bare domain name", raw)
	}
	if len(domain) > 253 {
		return "", fmt.Errorf("dns domain %q exceeds maximum length", raw)
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", fmt.Errorf("dns target %q cannot be a bare ip address", raw)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("dns target %q must be a multi-label domain name", raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid dns domain label in %q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid dns domain label hyphen in %q", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid character in dns domain %q", raw)
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", fmt.Errorf("invalid numeric tld in dns domain %q", raw)
	}
	for _, blocked := range blockedDNSSuffixes {
		if domain == blocked || strings.HasSuffix(domain, "."+blocked) {
			return "", fmt.Errorf("dns domain %q uses reserved/private suffix .%s", raw, blocked)
		}
	}
	return domain, nil
}

func (a *Agent) admitDNSTarget(ctx context.Context, ep Endpoint, rawDomain string) (string, error) {
	domain, err := validatePublicDNSDomain(rawDomain)
	if err != nil {
		return "", err
	}
	if ep.IP != "" && a != nil {
		ip, parseErr := netip.ParseAddr(strings.TrimSpace(ep.IP))
		if parseErr != nil {
			return "", fmt.Errorf("invalid endpoint ip %q", ep.IP)
		}
		if guardErr := a.policy.validateIP(ip.Unmap()); guardErr != nil {
			return "", fmt.Errorf("dns endpoint ip rejected by target guard: %w", guardErr)
		}
	}
	if err := defaultDNSRateLimiter.wait(ctx, domain, defaultDNSTargetInterval); err != nil {
		return "", err
	}
	return domain, nil
}
