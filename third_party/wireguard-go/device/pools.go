/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"sync"
)

const (
	// waitPoolReserveBatch is the number of spare objects allocated when
	// sync.Pool is empty. sync.Pool drops its contents across GC, which makes
	// large fixed buffers (e.g. [MaxMessageSize]byte) get zeroed and allocated
	// again every cycle; a small GC-resilient reserve avoids that churn while
	// leaving the Get/Put fast path identical to sync.Pool.
	waitPoolReserveBatch = 32
	waitPoolReserveCap   = 2 * waitPoolReserveBatch
)

type WaitPool struct {
	pool    sync.Pool
	cond    sync.Cond
	lock    sync.Mutex
	count   uint32 // Get calls not yet Put back
	max     uint32
	new     func() any
	reserve []any // guarded by lock; survives GC
}

func NewWaitPool(max uint32, new func() any) *WaitPool {
	p := &WaitPool{max: max, new: new}
	p.cond = sync.Cond{L: &p.lock}
	return p
}

func (p *WaitPool) Get() any {
	if p.max != 0 {
		p.lock.Lock()
		for p.count >= p.max {
			p.cond.Wait()
		}
		p.count++
		p.lock.Unlock()
	}
	if x := p.pool.Get(); x != nil {
		return x
	}
	return p.getSlow()
}

func (p *WaitPool) getSlow() any {
	p.lock.Lock()
	if n := len(p.reserve); n > 0 {
		x := p.reserve[n-1]
		p.reserve[n-1] = nil
		p.reserve = p.reserve[:n-1]
		p.lock.Unlock()
		return x
	}
	p.lock.Unlock()

	// sync.Pool was emptied (typically by GC). Allocate a small batch once:
	// keep half in the GC-resilient reserve and seed sync.Pool with the rest.
	var spares [waitPoolReserveBatch - 1]any
	for i := range spares {
		spares[i] = p.new()
	}
	p.lock.Lock()
	keep := len(spares) / 2
	if room := waitPoolReserveCap - len(p.reserve); room < keep {
		keep = room
	}
	if keep > 0 {
		p.reserve = append(p.reserve, spares[:keep]...)
	}
	p.lock.Unlock()
	for i := keep; i < len(spares); i++ {
		p.pool.Put(spares[i])
	}
	return p.new()
}

func (p *WaitPool) Put(x any) {
	p.pool.Put(x)
	if p.max == 0 {
		return
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	p.count--
	p.cond.Signal()
}

func (device *Device) PopulatePools() {
	device.pool.inboundElementsContainer = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		s := make([]*QueueInboundElement, 0, device.BatchSize())
		return &QueueInboundElementsContainer{elems: s}
	})
	device.pool.outboundElementsContainer = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		s := make([]*QueueOutboundElement, 0, device.BatchSize())
		return &QueueOutboundElementsContainer{elems: s}
	})
	device.pool.messageBuffers = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new([MaxMessageSize]byte)
	})
	device.pool.inboundElements = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new(QueueInboundElement)
	})
	device.pool.outboundElements = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new(QueueOutboundElement)
	})
}

func (device *Device) GetInboundElementsContainer() *QueueInboundElementsContainer {
	c := device.pool.inboundElementsContainer.Get().(*QueueInboundElementsContainer)
	c.Mutex = sync.Mutex{}
	return c
}

func (device *Device) PutInboundElementsContainer(c *QueueInboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.inboundElementsContainer.Put(c)
}

func (device *Device) GetOutboundElementsContainer() *QueueOutboundElementsContainer {
	c := device.pool.outboundElementsContainer.Get().(*QueueOutboundElementsContainer)
	c.Mutex = sync.Mutex{}
	return c
}

func (device *Device) PutOutboundElementsContainer(c *QueueOutboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.outboundElementsContainer.Put(c)
}

func (device *Device) GetMessageBuffer() *[MaxMessageSize]byte {
	return device.pool.messageBuffers.Get().(*[MaxMessageSize]byte)
}

func (device *Device) PutMessageBuffer(msg *[MaxMessageSize]byte) {
	device.pool.messageBuffers.Put(msg)
}

func (device *Device) GetInboundElement() *QueueInboundElement {
	return device.pool.inboundElements.Get().(*QueueInboundElement)
}

func (device *Device) PutInboundElement(elem *QueueInboundElement) {
	elem.clearPointers()
	device.pool.inboundElements.Put(elem)
}

func (device *Device) GetOutboundElement() *QueueOutboundElement {
	return device.pool.outboundElements.Get().(*QueueOutboundElement)
}

func (device *Device) PutOutboundElement(elem *QueueOutboundElement) {
	elem.clearPointers()
	device.pool.outboundElements.Put(elem)
}
