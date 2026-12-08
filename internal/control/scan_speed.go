package control

import (
	"errors"
	"scanplatform/internal/webevidence"
)

const portShardTargetSeconds = 500

// ScanSpeed is frozen with the run; changing fleet defaults cannot change it.
type ScanSpeed struct {
	Profile         string `json:"scan_speed_profile,omitempty"`
	PortRatePPS     int    `json:"port_rate_pps,omitempty"`
	PortWaitSeconds int    `json:"port_wait_seconds,omitempty"`
	HTTPRateProfile string `json:"http_rate_profile,omitempty"`
}

func (p *ScanSpeed) normalize() error {
	switch p.Profile {
	case "":
		if p.PortRatePPS != 0 || p.PortWaitSeconds != 0 || p.HTTPRateProfile != "" {
			return errors.New("custom speed parameters require scan_speed_profile")
		}
		return nil // Historical API clients retain their existing HTTP profile.
	case "safe":
		p.PortRatePPS, p.PortWaitSeconds, p.HTTPRateProfile = 10000, 5, webevidence.HTTPRateSafe
	case "fast-nomiss":
		p.PortRatePPS, p.PortWaitSeconds, p.HTTPRateProfile = 20000, 5, webevidence.HTTPRateFast
	case "custom":
		if p.PortRatePPS < 1000 || p.PortRatePPS > 20000 || p.PortWaitSeconds < 2 || p.PortWaitSeconds > 5 || !webevidence.ValidHTTPRateProfile(p.HTTPRateProfile) {
			return errors.New("custom speed requires port_rate_pps=1000..20000, port_wait_seconds=2..5 and http_rate_profile=safe|fast-nomiss")
		}
	default:
		return errors.New("unsupported scan_speed_profile")
	}
	return nil
}

func portShardTimeout(targets, rate, wait int) int {
	// Budget for SYN and responding-port ACK traffic, receive tail and drain.
	return max(180, (targets*65535*2+rate-1)/rate+wait+30)
}
