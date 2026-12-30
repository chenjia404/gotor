package circuit

import "context"

// CloseControlCircuit 返回实际关闭的电路和编号是否有效。
// IfUnused 遇到占用时成功但不拆路。检查与禁止新流共享分配器的锁。
func (m *Manager) CloseControlCircuit(id uint32, ifUnused bool) ([]*Circuit, bool) {
	m.mu.Lock()
	c := m.circuits[id]
	if c == nil {
		m.mu.Unlock()
		return nil, false
	}
	closing, known := c.reserveControlClose(ifUnused)
	for _, leg := range closing {
		if m.circuits[leg.ID] == leg {
			delete(m.circuits, leg.ID)
		}
	}
	m.mu.Unlock()
	// 关闭可能触发配对电路清理和连接回调，不能持有管理器锁。
	for _, leg := range closing {
		leg.Close()
	}
	return closing, known
}

func (c *Circuit) reserveControlClose(ifUnused bool) ([]*Circuit, bool) {
	set := c.confluxSet()
	legs := []*Circuit{c}
	if set != nil {
		// 与 Conflux 调度器一致，先锁定配对关系，再检查两条路径。
		set.mu.Lock()
		defer set.mu.Unlock()
		for _, leg := range set.legs {
			if leg != nil && leg.circ != nil && leg.circ != c {
				legs = append(legs, leg.circ)
			}
		}
	}
	if len(legs) == 2 && legs[0].ID > legs[1].ID {
		legs[0], legs[1] = legs[1], legs[0]
	}
	for _, leg := range legs {
		leg.mu.Lock()
		defer leg.mu.Unlock()
	}
	for _, leg := range legs {
		if leg.conflux != set || leg.controlClosing || leg.State == StateClosed {
			return nil, false
		}
		if ifUnused && len(leg.usedStreamIDs) != 0 {
			return nil, true
		}
	}
	for _, leg := range legs {
		leg.controlClosing = true
	}
	return legs, true
}

// 建路期间就能从 circuit-status 看到该电路。控制器取消后不能再挂接迟到的连接。
func (c *Circuit) beginBuild(cancel context.CancelFunc) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.controlClosing || c.State == StateClosed {
		return false
	}
	c.cancelBuild = cancel
	return true
}

func (c *Circuit) finishBuild() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelBuild = nil
	if c.controlClosing || c.State == StateClosed {
		return false
	}
	c.State = StateOpen
	return true
}
