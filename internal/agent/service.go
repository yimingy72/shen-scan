package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"time"

	"scanplatform/internal/rulelib"
)

type servicePayload struct {
	Executor       string         `json:"executor,omitempty"`
	Endpoints      []Endpoint     `json:"endpoints"`
	TimeoutSeconds int            `json:"timeout_seconds"`
	Rules          []rulelib.Rule `json:"rules"`
	RulesRef       string         `json:"rules_ref,omitempty"`
}

func (a *Agent) runService(ctx context.Context, task Task, emit func(Observation) error) (runErr error) {
	var payload servicePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return &TaskError{Reason: "invalid service payload: " + err.Error()}
	}
	if len(payload.Endpoints) == 0 {
		return &TaskError{Reason: "service task has no endpoints"}
	}
	ctx = a.withHTTPBudget(ctx, task)
	defer finishHTTPFetchBudget(ctx, &runErr)
	defer settleHTTPBudget(ctx)
	defer finishHTTPOwnershipBudget(ctx)
	if payload.Executor == "" || payload.Executor == "nmap" {
		return a.runFastService(ctx, payload, emit)
	}
	if payload.Executor != "builtin" {
		return &TaskError{Reason: "unsupported service executor", Retryable: false}
	}
	rules, err := a.resolveTaskRules(ctx, task, payload.RulesRef, payload.Rules, "port")
	if err != nil {
		return err
	}
	payload.Rules = rules
	fast := func(ctx context.Context, ep Endpoint) (Observation, bool) {
		ctx, cancel := context.WithTimeout(ctx, min(boundedTimeout(payload.TimeoutSeconds, serviceHTTPAdmissionTimeout), serviceHTTPAdmissionTimeout))
		defer cancel()
		obs, known := a.fastService(ctx, ep)
		if payload.Rules != nil && obs.Error == "" {
			applyPortRules(payload.Rules, &obs)
		}
		return obs, known
	}
	return runServiceLanes(ctx, payload.Endpoints, a.endpointSlots, a.serviceProbePool(), 0, fast, nil, emit)
}

func applyPortRules(rules []rulelib.Rule, obs *Observation) {
	input := rulelib.Input{Banner: obs.Banner, Service: obs.Service, Product: obs.Product, Version: obs.Version}
	obs.Product, obs.Version = "", ""
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		match, ok := rulelib.Match(rule, input)
		if !ok {
			continue
		}
		if match.Service != "" {
			obs.Service = match.Service
		}
		obs.Product, obs.Version = match.Product, match.Version
		obs.RuleID, obs.RuleName, obs.RuleRevision = rule.ID, rule.Name, rule.Revision
		obs.Engine, obs.Severity, obs.Evidence = rule.Engine, rule.Severity, match.Evidence
		return
	}
}

func contextDeadline(ctx context.Context, limit time.Duration) time.Time {
	deadline := time.Now().Add(limit)
	if contextLimit, ok := ctx.Deadline(); ok && contextLimit.Before(deadline) {
		return contextLimit
	}
	return deadline
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%x", v)
}
