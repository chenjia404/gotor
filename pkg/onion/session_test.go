package onion

import (
	"testing"

	"github.com/opd-ai/go-tor/pkg/circuit"
)

func TestReleaseSessionCircuits(t *testing.T) {
	mgr := circuit.NewManager()
	client := NewClient(nil).NewSession()
	adapter := NewCircuitAdapter(nil, mgr, nil, nil)
	client.SetCircuitBuilder(adapter)
	create := func(owned bool) uint32 {
		c, err := mgr.CreateCircuit()
		if err != nil {
			t.Fatal(err)
		}
		if owned {
			adapter.circs[c.ID] = c
		}
		return c.ID
	}
	other, intro, rend := create(false), create(true), create(true)
	client.ReleaseSessionCircuits(rend)
	if _, err := mgr.GetCircuit(intro); err == nil {
		t.Fatal("介绍点电路未释放")
	}
	failed := create(true)
	client.ReleaseSessionCircuits(0)
	if _, err := mgr.GetCircuit(failed); err == nil {
		t.Fatal("拨号失败后仍有会合电路")
	}
	for _, id := range []uint32{other, rend} {
		if err := mgr.CloseCircuit(id); err != nil {
			t.Fatal("误关了其他电路")
		}
	}
}

func TestNewSessionIsolation(t *testing.T) {
	root := NewClient(nil)
	a, b := root.NewSession(), root.NewSession()
	if a.cache != root.cache || b.cache != root.cache || a.authStore != root.authStore || b.authStore != root.authStore {
		t.Fatal("拨号未复用同一客户端的授权和描述符缓存")
	}
	a.StoreRendezvousState(3, &RendezvousState{CircuitID: 3})
	a.UpdateHSDirs([]*HSDirectory{{HSDir: true}})
	if len(b.consensus) != 0 || len(root.consensus) != 0 || len(b.rendezvousState) != 0 || len(root.rendezvousState) != 0 || a.hsdir == b.hsdir {
		t.Fatal("拨号之间意外共享了会合或选路状态")
	}
}
