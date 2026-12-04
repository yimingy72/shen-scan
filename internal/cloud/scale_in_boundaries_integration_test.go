package cloud

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
)

func (p *poolTestPoolFixture) wantWrites(distinct, deletes, creates int) {
	p.t.Helper()
	ids, calls, amount := p.totals()
	if len(ids) != distinct || calls != deletes || amount != creates {
		p.t.Fatalf("distinct deletes=%d calls=%d created=%d; want %d/%d/%d; actual=%v", len(ids), calls, amount, distinct, deletes, creates, p.calls)
	}
}

func samePoolDelete(a, b poolTestPoolCall) bool {
	return a.Action == "delete" && b.Action == "delete" && a.ClientToken == b.ClientToken && fmt.Sprint(a.IDs) == fmt.Sprint(b.IDs)
}

// A later target may add exits, but it cannot re-key any old done/unknown
// batch. Expansion waits for conservative occupancy to clear, then converges.
func TestPoolScaleInTargetChanges(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown=%t", unknown), func(t *testing.T) {
			p := poolTestPoolNew(t)
			p.deleteUnknown = unknown
			p.patch7()
			first := p.calls[0]
			p.patch(5, true, 10)
			p.wantWrites(5, 2, 0)
			second := p.calls[1]
			if len(second.IDs) != 2 || second.ClientToken != operationKey(p.c.cfg.poolID, "delete:"+strings.Join(second.IDs, ","), 11, 0) {
				t.Fatal("new target did not create a disjoint two-ID intent", p.calls)
			}
			p.patch(8, true, 11)
			p.wantWrites(5, 2, 0) // Generation change cannot bypass old cooldown/done.
			if unknown {
				p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE idempotency_key=$1", first.ClientToken)
				p.deleteUnknown, p.disappearOnDelete = false, true
				p.tick("old batch eligible under expanded target")
				if !samePoolDelete(first, p.calls[2]) {
					t.Fatal("target change rewrote the old retry identity", p.calls)
				}
				p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE idempotency_key=$1", second.ClientToken)
				p.tick("second disjoint batch eligible")
				if !samePoolDelete(second, p.calls[3]) {
					t.Fatal("second batch retry identity changed", p.calls)
				}
			} else {
				for _, call := range []poolTestPoolCall{first, second} {
					for _, id := range call.IDs {
						delete(p.visible, id)
					}
				}
				p.tick("first absence of accepted batches")
				p.wantWrites(5, 2, 0)
			}
			for i := 0; i < 4; i++ {
				p.tick("expanded target convergence")
			}
			wantCalls := 2
			if unknown {
				wantCalls = 4
			}
			p.wantWrites(5, wantCalls, 3)
			if len(p.visible) != 8 || p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 5 {
				t.Fatal("target expansion did not converge after terminal proof")
			}
		})
	}
}

func TestPoolScaleInPartialAbsenceKeepsRetryIdentity(t *testing.T) {
	p := poolTestPoolNew(t)
	p.deleteUnknown = true
	p.patch7()
	first := p.calls[0]
	delete(p.visible, first.IDs[0])
	p.tick("one member missing before cooldown")
	p.wantWrites(3, 1, 0)
	if p.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=1 AND NOT release_confirmed") != 1 {
		t.Fatal("first absence lost conservative occupancy")
	}
	p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE operation='delete'")
	p.deleteUnknown, p.disappearOnDelete = false, true
	p.tick("partial batch retry after cooldown")
	if len(p.calls) != 2 || !samePoolDelete(first, p.calls[1]) {
		t.Fatal("partial absence shrank the retry request or changed its token", p.calls)
	}
	p.tick("first absence of remaining members")
	if p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 1 {
		t.Fatal("retry acceptance released the remaining members")
	}
	p.tick("second absence of remaining members")
	p.wantWrites(3, 2, 0)
	if len(p.visible) != 7 || p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 3 {
		t.Fatal("partial deletion failed to converge")
	}
}

func TestPoolScaleInNewFaultUsesSeparateIntent(t *testing.T) {
	p := poolTestPoolNew(t)
	p.deleteUnknown = true
	p.patch7()
	first := p.calls[0]
	broken := p.visible["i-worker-00"]
	broken.OperationLocks = ecs.OperationLocksInDescribeInstances{LockReason: []ecs.LockReason{{LockReason: "Recycling"}}}
	p.visible[broken.InstanceId] = broken
	p.tick("new recycling fault during old cooldown")
	p.wantWrites(4, 2, 0)
	if fmt.Sprint(p.calls[1].IDs) != "[i-worker-00]" {
		t.Fatal("new fault expanded an old intent or selected healthy replacements", p.calls)
	}
	p.tick("same target and fault do not re-key either intent")
	p.wantWrites(4, 2, 0)
	p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE operation='delete'")
	p.deleteUnknown, p.disappearOnDelete = false, true
	p.tick("both independent intents eligible")
	if len(p.calls) != 4 || !samePoolDelete(first, p.calls[2]) || !samePoolDelete(p.calls[1], p.calls[3]) {
		t.Fatal("retry combined old target and new fault", p.calls)
	}
	p.tick("one absence of four exits")
	p.wantWrites(4, 4, 0)
	p.tick("two absences allow only one legitimate fault replacement")
	p.tick("replacement visible")
	p.wantWrites(4, 4, 1)
	if len(p.visible) != 7 {
		t.Fatal("fault replacement failed to converge")
	}
}

func TestPoolScaleInPendingCreateWaitsForVisibleSurplus(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown=%t", unknown), func(t *testing.T) {
			p := poolTestPoolNew(t)
			for i := 7; i < 10; i++ {
				delete(p.visible, fmt.Sprintf("i-worker-%02d", i))
			}
			p.holdCreates, p.createUnknown = true, unknown
			p.tick("desired10 with seven visible initiates real create3")
			p.wantWrites(0, 0, 3)
			create := p.calls[0]
			p.patch7()
			p.wantWrites(0, 0, 3) // Pending supply cannot pre-delete the seven needed.
			if unknown {
				p.tick("unknown create retains reservation")
				if p.count("SELECT count(*) FROM cloud_operations WHERE operation='create' AND state='unknown' AND amount=3") != 1 {
					t.Fatal("unknown creation lost conservative reservation")
				}
			} else if p.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=1 AND NOT release_confirmed") != 3 {
				t.Fatal("first absence of accepted create lost conservative occupancy")
			}
			p.wantWrites(0, 0, 3)
			for id, item := range p.newInstances {
				p.visible[id] = item
			}
			p.disappearOnDelete = true
			p.tick("pending instances really appear, visible surplus may now exit")
			p.wantWrites(3, 1, 3)
			if p.count("SELECT count(*) FROM cloud_operations WHERE idempotency_key=$1 AND state='done'", create.ClientToken) != 1 {
				t.Fatal("observed operation tags did not resolve create identity")
			}
			for i := 0; i < 3; i++ {
				p.tick("visible surplus convergence")
			}
			p.wantWrites(3, 1, 3)
			if len(p.visible) != 7 {
				t.Fatal("late creates failed to converge without pre-deleting needed supply")
			}
		})
	}
}

func TestPoolScaleInDisableKeepsPriorIntent(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown=%t", unknown), func(t *testing.T) {
			p := poolTestPoolNew(t)
			p.deleteUnknown = unknown
			p.patch7()
			first := p.calls[0]
			p.patch(7, false, 10)
			p.wantWrites(10, 2, 0)
			if len(p.calls[1].IDs) != 7 {
				t.Fatal("disable reissued the old batch as part of a larger request", p.calls)
			}
			p.tick("disabled pool stable before retry")
			p.wantWrites(10, 2, 0)
			calls := 2
			if unknown {
				p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE operation='delete'")
				p.deleteUnknown, p.disappearOnDelete = false, true
				p.tick("disabled retries keep original requests")
				if len(p.calls) != 4 || !samePoolDelete(first, p.calls[2]) || !samePoolDelete(p.calls[1], p.calls[3]) {
					t.Fatal("disable rewrote retry identity", p.calls)
				}
				calls = 4
			} else {
				clear(p.visible)
			}
			p.tick("disabled first absence")
			p.tick("disabled second absence")
			p.tick("disabled convergence")
			p.wantWrites(10, calls, 0)
			if len(p.visible) != 0 || p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 10 {
				t.Fatal("disabled pool failed to converge")
			}
		})
	}
}

func TestPoolScaleInRetryVerifiesAllOriginalTags(t *testing.T) {
	p := poolTestPoolNew(t)
	p.deleteUnknown = true
	p.patch7()
	first := p.calls[0]
	id := first.IDs[0]
	item := p.visible[id]
	item.Tags.Tag = []ecs.Tag{{TagKey: poolTag, TagValue: "foreign-pool"}}
	p.visible[id] = item
	p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE operation='delete'")
	p.tick("foreign member prevents original batch retry")
	p.wantWrites(3, 1, 0)
	var warning string
	if err := p.db.QueryRow(p.ctx, "SELECT error FROM worker_pool WHERE singleton").Scan(&warning); err != nil || !strings.Contains(warning, "without managed pool tag") {
		t.Fatal("retry omitted full-batch pool-tag verification", warning, err)
	}
	if p.count("SELECT count(*) FROM cloud_instances WHERE instance_id=$1 AND NOT release_confirmed", id) != 1 {
		t.Fatal("foreign tag released conservative occupancy")
	}
	item.Tags.Tag = []ecs.Tag{{TagKey: poolTag, TagValue: p.c.cfg.poolID}}
	p.visible[id] = item
	p.deleteUnknown, p.disappearOnDelete = false, true
	p.tick("verified original batch can retry")
	if len(p.calls) != 2 || !samePoolDelete(first, p.calls[1]) {
		t.Fatal("tag recovery changed retry identity", p.calls)
	}
	p.tick("tag recovery first absence")
	p.tick("tag recovery second absence")
	p.wantWrites(3, 2, 0)
}
