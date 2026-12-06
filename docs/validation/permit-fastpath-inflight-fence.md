# HTTP in-flight ownership — Kill Gate P1 repair

Parent: `3ee39c21fd3606045987723537ffe9370edf9117`.
The previous Stage B samples describe that parent only. Their observed concurrency
of one did not prove exclusion for arbitrary Agents or delayed responses. This
repair requires a fresh independent Kill Gate Stage 2; no official benchmark was
run for this repair, and no new performance or all-module-green claim is made.

## Failure and scope

An authorized Count=1 rate lease can end after 90ms, with the next IP reservation
available after 200ms, while the first HTTP response is still outstanding for
seconds. Another Agent could legitimately acquire rate credit and overlap it.
Rate reservation is not evidence of response-body or socket closure.

The coordinator explicitly limited this repair to global exclusion between
Agents by actual connected IP, native Agent HTTP lifetime exclusion, and helper
execution/process pins that exclude other Agents and native requests. The frozen
fingerprint helper has four active-template workers and a custom keepalive
transport without MaxConnsPerHost. Its existing parallel multi-URL behavior does
not pass through the common HTTP transport. This repair does **not** serialize
those requests within that unmodified helper. The coordinator assigned that
separate boundary to Phase 5 on current main. Neither helper source tree changes.

## Ownership protocol and safety argument

`internal/httpcredit/ownership.go` defines protocol version 1. Registration
advertises the capability, and a claim advertises it back before an Agent sends
the optional rate-protocol field. Rate-only prefetch remains independent of
execution. Helpers still receive only the existing local admission bearer token;
they receive no worker or Control credential.

`internal/control/http_ownership.go` canonicalizes IPv4-mapped addresses and
serializes acquisition/release with a PostgreSQL advisory lock on actual IP.
An ownership record is bound to a caller-selected random epoch, worker, instance,
session, process nonce and anchoring task/attempt. Its `http_inflight` quota is
active with infinite validity. Any non-released ownership quota blocks other
owners, including `suspect` and `revoking`. Task completion and quota renewal
explicitly exclude this dimension. Existing confirmed instance/session stop
recovery remains authoritative and releases exactly that stopped session.

Acquisition commits before a target dial or manual HTTP write. An Agent holds
native references through Body.Close **and** connection closure; queued requests
do not open target sockets. The common transport joins late asynchronous dials,
closes their returned sockets, and only then invokes its end hook. Response
headers, EOF without Body.Close, caller cancellation alone, rate-slot expiry and
the unchanged 15-second rate TTL cannot release this ownership. The existing
90ms rate windows and 110ms spacing are unchanged.
Concurrent transport, timer and consumer closers join one underlying Close;
the end hook cannot mistake a second ErrClosed for completion of an earlier
still-pending close. The fault regression failed before this synchronization
and is included in the final race run.

Manual service probes close their socket before unlocking the local IP slot.
Result-upload failure cancels and joins endpoint workers before a task-level
manual scope ends. An exact-IP external service-tool batch also holds execution
references and that local slot through the real process Wait, including errors;
it cannot overlap another Agent's or local native HTTP execution.

`internal/agent/http_ownership.go` shares one owner epoch per local actual IP,
and native requests retain the local single-IP semaphore through that lifetime.
Burst requests reuse it, while idle native owners release after a short local
idle period **only if** their reference count is zero and they have no helper
pin. The idle timer never establishes closure: the lifetime end hooks do.

External helper executions hold a reference and a process pin. An IPC reply
does not clear the pin. A remote waiter or local native contender marks the
owner draining; new executions wait. The Agent's helper lock then waits for
current IPC calls, kills and waits resident helper process groups, and clears
pins only after actual process exit. A queued execution rechecks draining after
its helper-lock wait, drops an old reference and rejoins handoff if necessary;
only a current non-draining epoch can re-pin and start a process. Existing local callback continuations may finish while draining;
fresh helper executions cannot skip the drain. Native callers cannot reuse a
resident helper's pin. This deliberately favors safety over warm caches during
cross-owner handoff.

Explicit quiescent release uses the exact anchoring epoch and identity. A
candidate ID exists before acquisition RPC, so a cancelled/lost-ack acquisition
can be explicitly closed even if it committed. Closing an unknown candidate
creates a tombstone under the same IP lock; a late acquisition cannot resurrect
it. Lost release acknowledgements retry idempotently. An old release cannot
release a replacement epoch, alter new attempts or remove a newer waiting token.

Waiters receive monotonically ordered queue positions under the IP lock. A new
owner cannot bypass the first live waiter. Cancellation removes only the exact
candidate; invalid pending tasks may lose priority because they never obtained
execution rights. No occupied owner is reclaimed this way. A disconnected
holder blocks handoff until explicit closure or reliable ConfirmWorkerStopped;
safe availability during an unbounded network partition is not promised.
A reachable owner also receives a drain request for its suspect/revoking epoch,
even without a competitor. Status is read-only: it still waits for native end
hooks or real helper stop before sending an explicit release. This avoids a
healthy owner remaining frozen after a failed task's helper becomes uncertain.
Every non-owner arrival is queued, including arrivals in an unowned gap while
the first waiter has not retried. Legacy implicit epochs use a reserved token
namespace: identical worker/session/nonce values cannot mix legacy opaque
execution with the explicit native protocol or upgrade its release semantics.

## Rolling upgrade boundary

The idempotent migration conservatively backfills pre-upgrade endpoint bindings
as suspect ownership quotas, including multiple unknown historical holders of
one IP. Their ages and previous task completion are not stop evidence. Recovery
must confirm every such instance/session has stopped before that IP can pass to
a new owner. Deployments should drain and confirm old workers during upgrade.
Legacy callers keep their wire format, but their implicit ownership remains
held until confirmed stop because they cannot attest socket/helper quiescence.
New process nonces cannot inherit another process's held execution rights.
All Control instances serving the database must use the ownership-aware version
before traffic resumes; this migration cannot make older Control code enforce
a protocol it does not implement. There is no mixed-Control-version guarantee.
Resident helper pins can outlive task completion and defer run deletion until
the helper drain or Agent stop proves closure; elapsed time cannot clear them.

## Validation

The coordinator released the other track's quiet CPU window before compilation
or PostgreSQL startup. Tests use GOMAXPROCS=1, Go package parallelism 1 and an
owned fresh PostgreSQL cluster with isolated schemas. Final results and named
optional skips are recorded in `permit-fastpath-inflight-tests.json`.

| Run | Passed packages | Passed top-level events | Passed subtest events | Failed events | Optional skipped events |
| --- | ---: | ---: | ---: | ---: | ---: |
| Targeted real-PG race | 3 | 36 | 31 | 0 | 0 |
| Root real-PG race | 13 | 430 | 528 | 0 | 43 |

The root command exited 0:

```sh
GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 -timeout=6m -json ./...
```

Runtime: Go 1.25.3, PostgreSQL 16.2, Linux/amd64. Root totals are 958 passing
test events and 43 explicitly named optional skips; parent and subtest events
are counted separately, not presented as independent test scenarios. There
were zero skips for missing PostgreSQL. Optional skips by package are Agent 25,
Control 14, PoC policy 1 and rule source 3. Their full test names and reasons,
all package/test verdicts, source hashes and raw event-input hashes are in the
JSON evidence. These skips include installed-helper/tool, browser/UI, live
source/archive and optional full-range/Nmap fixtures; they are not passes.

The new regressions exercise two real Agent instances, production admission and
Control handlers, real PostgreSQL transactions and loopback HTTP traffic:

- Count=1 permission, 1.6-second response delay: B waits beyond the old 200ms
  reservation boundary; exactly two requests and peak in-flight concurrency one.
- Distinct domain aliases, ports and tasks sharing actual IP; flushed headers,
  slow body, EOF without Close, and same-Agent open Body exclusion.
- A real child process uses local admission and returns IPC while its response
  body/socket stays live. Other-Agent and same-Agent native contenders wait
  until the Agent kills and waits the process. A parent-only fixture secret is
  absent from the child's environment.
- Real committed acquisition/release acknowledgements are lost. The first Agent
  sends no target request; its candidate remains fenced until explicit close,
  and a lost close acknowledgement is safely retried.
- Credit expiry, expired quota timestamps, suspect/revoking states, task
  completion, incorrect confirmed-stop session, restarted process nonce, wrong
  attempt, old completion after a replacement epoch, cancelled acquisition
  tombstones, three ordered waiters, and idempotent migration with two unknown
  pre-upgrade holders.
- New arrivals during an unowned handoff gap, and same-nonce attempts to mix
  explicit native and opaque legacy epochs. Both tests failed before the
  respective queue-registration/protocol-isolation fixes and passed afterward.
- Transport body/socket close ordering, late asynchronous dial cancellation and
  the common helper transport's per-process IP gate across ports.

The existing 128-task real-wire credit micro audits rate writes separately from
new ownership writes. All callback counts distinguish permit callbacks from
ownership RPCs. Added ownership transactions must not be hidden as rate savings;
neither this micro nor the older official samples establishes a new end-to-end
performance result.

The 128-task micro observed exactly 128 target requests, 2 permit callbacks,
2 permit-writing transactions and 2 separate ownership-writing transactions,
with no rolling-second wire-rate violation. It does not start the ownership
maintenance loop: the four tested writes exclude fixture task setup/completion
and do not measure background status reads or total platform traffic. The
production maintainer polls read-only status every 250ms only while it has
owners; opaque helper handoff may stop/restart warm processes. Those costs need
fresh official and scaled-workload measurement in independent Stage 2.

Existing offline rate/progress fixtures now advertise version 1 and explicitly
prefetch rate, because they never open a target socket. Separate legacy tests
retain the old single-grant/credit wire formats and require confirmed stop.
The offline DNS sink now pairs a successful BeforeDial with AfterDial even on
its simulated dial error. No target guard assertion, quota fence, version check,
judge threshold or golden expectation was removed.

The official runner/judge, golden baseline and both independent helper module
trees remain untouched. The previous report's inherited independent web-module
isolation/truncation failures remain unverified here. This root-module repair
does not erase them or certify the helper's internal parallel branch.

Final hygiene: the owned PostgreSQL server was stopped and its data removed;
the transient benchmark report/cache were removed. No workspace build, test,
owned PostgreSQL or fixture helper process remained. Protected paths have zero
diff; the complete added diff contains no machine absolute paths, private keys,
credential patterns or binaries, and diff whitespace checks pass. The tested
Go source hashes match the committed-source candidate exactly.
