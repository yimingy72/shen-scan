package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// One procfs snapshot instead of recursively scanning every host PID for each
// descendant. Sampling must not dominate rendering or contend with admission.
func browserProcTreeRSS(root int) (uint64, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	type item struct {
		parent int
		rss    uint64
	}
	items := map[int]item{}
	children := map[int][]int{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		end := strings.LastIndexByte(string(raw), ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(raw[end+1:]))
		if len(fields) < 22 {
			continue
		}
		parent, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		rss, err := strconv.ParseUint(fields[21], 10, 64)
		if err != nil {
			continue
		}
		items[pid] = item{parent: parent, rss: rss * uint64(os.Getpagesize())}
		children[parent] = append(children[parent], pid)
	}
	if _, ok := items[root]; !ok {
		return 0, fmt.Errorf("browser PID is no longer available")
	}
	pending := []int{root}
	seen := map[int]bool{}
	var total uint64
	for len(pending) > 0 {
		pid := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		total += items[pid].rss
		pending = append(pending, children[pid]...)
	}
	return total, nil
}
