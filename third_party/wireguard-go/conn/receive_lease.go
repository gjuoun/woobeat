/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"reflect"
)

// A ReceiveView is one received packet stored in Bind-owned memory.
//
// Packet aliases that memory (zero-copy) and is only valid until the view is
// released. Several views in one lease may alias different slices of the same
// underlying receive buffer (for example GRO segments): the Bind must keep that
// buffer alive and out of reuse until every view aliasing it has been released.
// Endpoint is the source endpoint for this packet.
type ReceiveView struct {
	Packet   []byte
	Endpoint Endpoint
}

// A ReceiveLease is a batch of packet views owned by a Bind.
//
// The device obtains a lease from a LeaseReceiveFunc, calls Views once, and
// must call ReleaseView(i) exactly once for every index i in
// [0, len(Views())). Views may be released in any order and from different
// goroutines; ReleaseView must be safe for concurrent use. The Bind must reclaim
// the underlying receive buffer (and any pooled lease state) only after every
// view aliasing it has been released.
//
// The device must not read, write, or retain any Packet slice, or call Views,
// after releasing the last view that depends on it.
type ReceiveLease interface {
	Views() []ReceiveView
	ReleaseView(i int)
}

// A LeaseReceiveFunc receives at least one packet from the network into
// Bind-owned memory and returns it as a lease of packet views.
//
// On success it must return a non-nil lease with at least one view and a nil
// error. On error it must return a nil lease and reclaim any partially received
// buffers before returning. The returned functions must keep returning an error
// matching net.ErrClosed after Bind.Close, like ReceiveFunc.
type LeaseReceiveFunc func() (lease ReceiveLease, err error)

// ReceiveLeaseBind is an optional interface implemented by Bind objects that
// own their receive buffers and support zero-copy leased delivery of packets to
// the device. Bind implementations that do not implement it, or that report no
// lease-capable functions, continue to use the ordinary ReceiveFuncs returned
// by Open unchanged.
type ReceiveLeaseBind interface {
	// LeaseReceive is called by the device once immediately after a successful
	// Open, before any ReceiveFunc returned by Open is invoked. It returns one
	// LeaseReceiveFunc per ReceiveFunc returned by Open, in the same order.
	//
	// A nil or empty result means no lease support. A non-nil result must have
	// the same length as openFns; a nil entry at index i makes the device use
	// openFns[i] unchanged. Returned functions remain valid until Close.
	LeaseReceive(openFns []ReceiveFunc) []LeaseReceiveFunc
}

func (fn LeaseReceiveFunc) PrettyName() string {
	return prettyName(reflect.ValueOf(fn).Pointer())
}
