# Experimental prototype 1A

This standalone module is a local experiment, not an Agent execution backend.
The Agent still uses the scoped CLI backend. The prototype accepts only bounded
HTTP loopback fixtures and a loopback scope proxy, receives no control credentials,
and loads/compiles Nuclei v3.11.1 templates once per process. Its parent driver
recycles the process group after the configured experiment epochs.

This intermediate checkpoint retains both prototypes because the coordinator
reserved the host for the Phase 0 golden benchmark before compilation completed.
The SDK/CLI comparison has **not run**. After the CPU window is released, run the
comparison under `experiments/fp-nuclei`, select a winner from measured latency,
peak RSS, result completeness and maintenance cost, then delete the losing
prototype before completing Stage A. If 1A wins, production integration and its
full guard/lifecycle validation are still required.

Nuclei v3.11.1 requires Go 1.26 or newer. Use an installed toolchain via `PATH`
and `GOTOOLCHAIN=local`; do not download a toolchain during the experiment.
