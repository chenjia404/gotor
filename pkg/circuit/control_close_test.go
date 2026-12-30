package circuit

import (
	"context"
	"sync"
	"testing"
)

func TestControlCircuitPair(t *testing.T) {
	_, a, b, _, _ := newTestConfluxSet(t)
	m := NewManager()
	m.circuits[a.ID], m.circuits[b.ID] = a, b
	sid, err := a.AllocateStreamID()
	if err != nil {
		t.Fatal(err)
	}
	if closed, ok := m.CloseControlCircuit(b.ID, true); !ok || len(closed) != 0 || a.GetState() != StateOpen || b.GetState() != StateOpen {
		t.Fatal("IfUnused 误关了配对路径上的流")
	}
	a.ReleaseStreamID(sid)
	if closed, ok := m.CloseControlCircuit(b.ID, true); !ok || len(closed) != 2 || len(m.ListCircuits()) != 0 {
		t.Fatal("释放流后未清理两条路径")
	}
	for _, leg := range []*Circuit{a, b} {
		if leg.GetState() != StateClosed {
			t.Fatal("配对电路仍开放")
		}
		if _, err := leg.AllocateStreamID(); err == nil {
			t.Fatal("关闭后仍然可以分配流")
		}
		if _, ok := m.CloseControlCircuit(leg.ID, false); ok {
			t.Fatal("重复关闭应失败")
		}
	}
}

func TestControlCircuitWhileBuilding(t *testing.T) {
	m := NewManager()
	c, err := m.CreateCircuit()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if !c.beginBuild(cancel) {
		t.Fatal("无法开始建路")
	}
	if closed, ok := m.CloseControlCircuit(c.ID, true); !ok || len(closed) != 1 || ctx.Err() == nil {
		t.Fatal("未取消建路任务")
	}
	if c.finishBuild() || c.GetState() != StateClosed {
		t.Fatal("迟到的建路结果重新开放了电路")
	}
}

func TestControlCircuitVsAllocate(t *testing.T) {
	for range 100 {
		m := NewManager()
		c, err := m.CreateCircuit()
		if err != nil {
			t.Fatal(err)
		}
		c.SetState(StateOpen)
		var wg sync.WaitGroup
		var sid uint16
		wg.Go(func() { sid, _ = c.AllocateStreamID() })
		closed, ok := m.CloseControlCircuit(c.ID, true)
		wg.Wait()
		if !ok || (len(closed) == 0) != (sid != 0) {
			t.Fatal("分配和空闲关闭未互斥")
		}
		if sid != 0 {
			if legs, ok := m.CloseControlCircuit(c.ID, false); !ok || len(legs) != 1 {
				t.Fatal("未强制关闭有流电路")
			}
			if _, err := c.ReadFromStream(t.Context(), sid); err == nil {
				t.Fatal("关闭后仍能读取流")
			}
		}
	}
}
