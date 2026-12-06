package agent

import "os"

// Native scanners need runtime/library paths, not Agent, Control or cloud
// credentials. An allowlist also excludes newly introduced credential names.
func scanToolEnvironment() []string {
	env := []string{"NO_COLOR=1"}
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "NMAPDIR", "LD_LIBRARY_PATH", "SHEN_BENCH_OWNED_LOCAL"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}
