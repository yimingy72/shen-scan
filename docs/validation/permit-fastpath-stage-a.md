# Permit / service Stage A

Base: `d6e0c76e0ee0aff3c233464bccf566c703364a32`. Branch: `exp/10x-permit-fastpath`.

## Credit ownership and rate boundary

New task assignments advertise `http_credit_version=1`; old assignments can learn
support from a legacy response. The existing HTTP permit route remains available.
The authenticated Agent owns all credit and item callbacks. Helpers receive only
their existing random item bearer token, never Control credentials or leases.
Nmap, its version probe and Masscan use an explicit runtime environment allowlist
that excludes Control/cloud credentials, including future credential names.

For ordinary HTTP tasks, the Agent shares the reserved rate slots by IP within
one session, including across completed short tasks and different authorized
origins. Each consumer still validates its current task origin, pins its final
IP locally, and runs under that execution's cancellation/authorization context.
Full-profile/browser tasks retain separate cumulative reservations and never
enter this shared pool. Closing a completed ordinary anchor records rate usage
only; it cannot modify a result, refund another task or release a target quota.

A credit request binds its anchor task, attempt, worker, session, process nonce,
final connection IP, origin, port and segment. PostgreSQL locks run, task, worker and active target allocations
using the existing authorization checks. Both legacy and credit paths use that
same check, including token rotation, run/pool state and suspect/revoking fences.
Service HTTP detection uses its service allocation and the same actual-IP HTTP
bucket. DNS/endpoint binding cannot change within an execution. Agent address
guards also reject documentation prefixes, mapped metadata and scoped addresses.

Each lease contains at most 128 numbered slots and lasts at most 15 seconds,
further shortened by task/rate/quota/browser/full-profile deadlines. Slot starts
are 110 ms apart and each slot's validity window is 90 ms. For eleven admissions,
even opposite edges of their windows are separated by at least
`10*110-90=1010 ms`. Thus a rolling second contains at most ten credit admissions
to one IP. Twenty-five independent cluster lanes impose at most 250 credit
admissions per rolling second across IPs. IP and lane reservations remain in the
database until their end plus a 110 ms boundary gap. They never move backwards.

Mixed-version operation drains outstanding legacy receipt windows before a
credit lane starts. Legacy admissions wait until all credit lanes are clear;
new Agents learn credit support even from a denied legacy response. Retry hints
remain bounded to 5000 ms so older Agents can poll without rejecting the response.
The legacy
single/batch interface retains its historical cooperative admission semantics;
its 500 ms validity is not a strict wire-arrival rate guarantee.

The Agent maps not-before from **receive** time and expiry from **send** time,
with a 5 ms safety margin. This needs no shared wall-clock origin. A reply with
RTT consuming its whole slot window yields no usable credit. A wall/monotonic
clock discontinuity greater than the margin fails closed. The timing proof
assumes bounded clock progression, including the PostgreSQL admission clock;
arbitrary forward database clock steps are outside that proof. Pacing never holds
the budget lock. Issued credits, including cancelled future waits, stay charged.

The proof is for cooperative admission inside these checked windows. As with
the existing helper transport, it is not an OS/network wire-rate proof against
an arbitrary process suspension between the final check and a socket write.
A requirement for that stronger guarantee needs enforced egress pacing; extending
TTL or concealing this distinction is not a solution.

## Fault and accounting rules

* Exact sequence replay returns the same lease; changed/superseded bodies fail.
  The high-water sequence includes the full allocated range.
* Timely settlement records the issued `grant_count` once. Only the unissued
  portion of a cumulative request budget is refunded. Rate slots are never
  returned early, including after confirmed process exit.
* Lost acknowledgement, crash, expiry or partition burns uncertain reservations.
  No local credit survives Agent restart; a fresh random issuer nonce also blocks
  receipt replay when a misconfigured restart preserves the session ID. Late/old-attempt/session settlements
  cannot refund a new execution. Settlement does not release target allocations.
* Suspect/revoking blocks acquisition and replay. Already authorized local work
  is bounded by the original credit deadline, at most 15 seconds; it cannot be
  recalled instantaneously across a partition. Allocation recovery still needs
  `ConfirmWorkerStopped` evidence and does not recycle quotas on TTL alone.
* Full-profile progress/browser accounting closes credit before reporting its
  final grant attestation. Segment/max-request limits still clamp the batch.
  Expired settlement stays conservatively reserved.

The best amortized transaction reduction is `128/(grant+settlement)=64x`.
The session pool amortizes ordinary single-request tasks together. Cumulative
request/segment budgets, contention and interrupted leases reduce that ratio. This is a ceiling and a measured micro workload, not a
claim that every production HTTP task achieves 50x. In particular an eight-request
segment cannot amortize two transactions to 50x without a different scope/accounting
protocol. The official workload must decide the Keep/Kill result.

## Streaming and service lanes

Masscan's existing bounded spool is consumed while the process runs. Port uploads
flush every 100 ms instead of one second. Immutable accepted positive receipts
continue to survive source failure independently of full-range coverage. The
early downstream budget reserves all priority ports, and uses its remaining
slots for nonstandard ports immediately. A late flood cannot consume priority
reservations. All positive port evidence remains stored; only fingerprint fanout
is capped. The remaining sparse-target tail is drained when discovery settles.

The default Nmap service path first runs bounded native Go detection (350 ms per
endpoint, bounded frame/header bytes and connection deadlines). It covers HTTP,
TLS/HTTPS with SNI and ALPN, SSH, framed MySQL greeting, PostgreSQL ErrorResponse,
Redis PING, FTP, SMTP, RDP negotiation and existing common banner parsers. A port
number alone is never evidence. Unknown and malformed replies remain candidates.
Raw printer port 9100 keeps the existing active-probe exclusion.

Fast workers and one Agent-wide slow worker have separate slots; each task queues
at most sixteen slow endpoints. Each target within a task gets a three-second slow budget.
Unknowns use the existing Nmap parser/process cancellation, one endpoint at a
time. Queue overflow, missing binaries and deadlines are explicit incomplete
observations. Fast results are emitted while slow work remains outstanding.
The original endpoint concurrency cap is still acquired on both paths.

Protocol references: [PostgreSQL message formats](https://www.postgresql.org/docs/17/protocol-message-formats.html),
[RDP negotiation response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/b2975bdc-6d56-49ee-9c57-f2ff3a0b6817).

## Validation

The final root-module command passed with a disposable real PostgreSQL instance:

```sh
GOMAXPROCS=1 go test -race -p 1 ./... -count=1
```

`CONTROL_TEST_DATABASE_URL` selects the disposable database. All ten packages
with tests passed; two packages have no tests. Existing external helper/browser
and live-cloud opt-in skips remain. No race detector finding or overspeed was
observed. The final native scanner credential test drives an actual child
process. The legacy concurrency test now checks actual 100 ms admission spacing
when contention spans multiple slots; the algorithm/rate limit was not relaxed.
Service-tail tests now require early nonstandard dispatch and preserve positive
evidence on failure/cancellation, while cancellation leaves no runnable service
work.

| Check | Observed result |
| --- | --- |
| PG transaction-ID audit, 128 logical grants | 128 legacy permit write transactions vs 2 credit transactions: 64x |
| Real Agent + Control + PG, 128 ordinary HTTP tasks/origins | 128 actual target arrivals, 2 callbacks, 2 permit write transactions, no rolling-second overspeed; 14.027 s |
| Live discovery with late flood/priority arrivals | 1110 positive receipts retained, early nonstandard work 16, final bounded work 64, priority recall 48/48 |
| Streaming list + real Nmap 7.80, 16 SSH/MySQL + 4 silent endpoints | Native identification 16/20, unknown eligible 4/20, actual Nmap execution 1 port, candidate fallback reduction 80%; barrier baseline 50.511 s vs streamed fast 3.819 s, 13.23x joint speed |
| Local credit bookkeeping, three runs | 335.8 / 339.3 / 354.1 ns per dispatch; median 339.3 ns, 48 bytes and one allocation; pacing/network/helper RPC excluded |

Only 16 identified ports count as native interceptions; the three unknown
ports whose shared slow budget expired do not inflate that count.

The Nmap measurement uses unmodified production arguments and real processes
against the same loopback endpoints. The silent endpoints and explicit Nmap
host timeouts are included in both outcomes; every endpoint gets a terminal
observation. It is a service-tail micro workload, not a claim about all Internet
service mixes. The combined streaming micro uses a timed Masscan list producer,
not external SYN discovery; official full-range recall awaits Stage B.

Stage B remains: 待 Phase 0 合入 `main` 后接入官方 `bench/diff_baseline.go` 验收,
run the official benchmark and prepare the independent Kill Gate. No change to
`AGENTS.md`, `IMPOSSIBLE.md`, `bench/`, or helper command modules is authorized here.

Detailed command outputs and micro measurements are in
[permit-fastpath-stage-a-results.txt](permit-fastpath-stage-a-results.txt).

Task-owned PostgreSQL/data, extracted Nmap runtime, downloads and temporary logs
were removed after validation. Forbidden paths are unchanged from the base; no
shared tools were removed, no push was made and no PR was created.
