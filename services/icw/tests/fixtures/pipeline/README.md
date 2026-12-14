These are saved, read-only API responses for authorized China Tobacco runs.

- `startup-*`: run `6d733712-7c43-4e1b-9a31-a94618d5b4a0`, failed before collection on 2026-12-07. The coordinator saved detail and progress responses; no upstream request was made for this regression.
- `partial-*`: historical run `7349a097-e2b3-484c-b2cb-eb923cb8b7fb`, saved after the earlier progress-unit fix. Discovery and persistence completed; five investment pages and 239 ICP companies remain incomplete.

The replay reconstructs aggregate work and company counters from these responses; it does not pretend they are raw database rows. The partial fixture's sealed producer represents the existing sealed snapshot, while the startup fixture has no observed work. Timestamps, run status, counts and units remain historical evidence, not a fresh query or a production data correction.
