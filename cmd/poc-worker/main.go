package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// Experimental isolated SDK worker. The parent supplies only local template
// paths and a scope proxy; no control credentials enter this process.
func main() {
	scanner := bufio.NewScanner(os.Stdin)
	var engine *nuclei.NucleiEngine
	var events, matches atomic.Int64
	defer func() {
		if engine != nil {
			engine.Close()
		}
	}()
	for scanner.Scan() {
		var job struct {
			Templates, Targets []string
			Proxy              string
		}
		if err := json.Unmarshal(scanner.Bytes(), &job); err != nil {
			panic(err)
		}
		if !localExperimentURL(job.Proxy) || len(job.Templates) == 0 || len(job.Templates) > 32 || len(job.Targets) == 0 || len(job.Targets) > 32 {
			panic("prototype requires a bounded local fixture and loopback scope proxy")
		}
		for _, target := range job.Targets {
			if !localExperimentURL(target) {
				panic("prototype targets must be local fixtures")
			}
		}
		started := time.Now()
		if engine == nil {
			opts := types.DefaultOptions()
			opts.Templates = job.Templates
			opts.ScanStrategy = "host-spray"
			opts.BulkSize, opts.TemplateThreads, opts.PayloadConcurrency = 1, 1, 1
			opts.RateLimit, opts.Retries, opts.Timeout = 1000, 0, 8
			opts.NoInteractsh, opts.DisableRedirects, opts.MatcherStatus = true, true, true
			opts.ResponseReadSize, opts.ResponseSaveSize = 1048576, 196608
			var err error
			engine, err = nuclei.NewNucleiEngine(nuclei.WithOptions(opts), nuclei.WithProxy([]string{job.Proxy}, true), nuclei.WithTemplateUpdateCallback(true, nil), nuclei.WithResultCallback(func(e *output.ResultEvent) {
				events.Add(1)
				if e.MatcherStatus {
					matches.Add(1)
				}
			}))
			if err != nil {
				panic(err)
			}
			if err = engine.LoadAllTemplates(); err != nil {
				panic(err)
			}
			engine.LoadTargets(job.Targets, false)
		}
		events.Store(0)
		matches.Store(0)
		if err := engine.ExecuteCallbackWithCtx(context.Background()); err != nil {
			panic(err)
		}
		fmt.Fprintf(os.Stdout, "{\"events\":%d,\"matches\":%d,\"elapsed_ms\":%.3f}\n", events.Load(), matches.Load(), float64(time.Since(started).Microseconds())/1000)
	}
}

func localExperimentURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Port() == "" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
