// Run independently: go run ./bench/diff_baseline.go --baseline ... --report ...
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"scanplatform/bench/judge"
	"scanplatform/bench/model"
)

func main() {
	b := flag.String("baseline", "bench/golden_baseline.json", "golden report")
	r := flag.String("report", "bench/report.json", "candidate report")
	flag.Parse()
	baseline, err := read(*b)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL baseline:", err)
		os.Exit(1)
	}
	report, err := read(*r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL report:", err)
		os.Exit(1)
	}
	bad, lines := judge.Compare(baseline, report)
	for _, l := range lines {
		fmt.Println(l)
	}
	if len(bad) > 0 {
		for _, b := range bad {
			fmt.Fprintln(os.Stderr, "FAIL:", b)
		}
		os.Exit(1)
	}
	fmt.Println("PASS: all Slop Meter gates satisfied")
}
func read(path string) (model.Report, error) {
	var r model.Report
	f, e := os.Open(path)
	if e != nil {
		return r, e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 32<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return r, e
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		return r, fmt.Errorf("trailing data in report")
	}
	return r, nil
}
