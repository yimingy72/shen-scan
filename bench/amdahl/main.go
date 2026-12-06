// amdahl prints necessary 10x budgets and an explicitly illustrative serial
// allocation. Overlapping stage spans cannot identify a causal serial fraction.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"

	"scanplatform/bench/judge"
	"scanplatform/bench/model"
)

func main() {
	path := flag.String("baseline", "bench/golden_baseline.json", "measured report")
	flag.Parse()
	b, e := os.ReadFile(*path)
	if e != nil {
		panic(e)
	}
	var r model.Report
	if e = json.Unmarshal(b, &r); e != nil {
		panic(e)
	}
	if bad := judge.Validate(r); len(bad) > 0 {
		fmt.Println("FAIL:", bad)
		os.Exit(1)
	}
	budget := r.TotalSeconds / 10
	var work float64
	for _, s := range r.Stages {
		work += s.WorkSeconds
	}
	fmt.Printf("T=%.3fs; >=10x end-to-end requires T_new<=%.3fs\n", r.TotalSeconds, budget)
	fmt.Println("phase                wall_s    work_s   required_wall<=s  necessary_wall_speedup  illustrative_serial_budget_s")
	for _, n := range judge.Stages {
		s := r.Stages[n]
		fmt.Printf("%-20s %8.3f %9.3f %18.3f %23.3fx %29.4f\n", n, s.WallSeconds, s.WorkSeconds, budget, s.WallSeconds/budget, budget*s.WorkSeconds/work)
	}
	fmt.Println("Stage spans overlap. Last column allocates T/10 proportional to summed leased work; it is a serial planning model, not measured critical-path attribution.")
	fmt.Println("Amdahl: S=1/((1-p)+p/s). Unchanged serial time must be <10% for finite >=10x acceleration of the remainder.")
	for _, p := range []float64{.8, .9, .95, .99} {
		needed := math.Inf(1)
		if 0.1-(1-p) > 1e-10 {
			needed = p / (.1 - (1 - p))
		}
		fmt.Printf("accelerated serial fraction p=%.0f%%: ceiling %.2fx; required speedup of accelerated work for 10x=%v\n", p*100, 1/(1-p), needed)
	}
	ip := ""
	count := 0
	for k, a := range r.Safety.PerIP {
		if a.Requests > count {
			ip, count = k, a.Requests
		}
	}
	floor := math.Max(0, float64(count-1)/10-.5)
	fmt.Printf("busiest owned IP %s: %d admitted messages; unchanged-count 10-grants/s floor >=%.3fs (conservative 500ms validity allowance); 10x budget=%.3fs\n", ip, count, floor, budget)
}
