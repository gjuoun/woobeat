/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

import (
	"bytes"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeTunReadDirectInPlace(t *testing.T) {
	pkt := make([]byte, 64)
	for i := range pkt {
		pkt[i] = byte(i*7 + 3)
	}
	hdr := virtioNetHdr{
		flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
		gsoType:    unix.VIRTIO_NET_HDR_GSO_NONE,
		hdrLen:     20,
		csumStart:  20,
		csumOffset: 6,
	}
	var wireHdr [virtioNetHdrLen]byte
	if err := hdr.encode(wireHdr[:]); err != nil {
		t.Fatal(err)
	}
	content := append(append([]byte{}, wireHdr[:]...), pkt...)
	f, err := os.CreateTemp(t.TempDir(), "tunread")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}

	const offset = 16
	directBuf := make([]byte, offset-virtioNetHdrLen+len(content))
	for i := 0; i < offset-virtioNetHdrLen; i++ {
		directBuf[i] = 0xaa
	}
	directSizes := make([]int, 1)
	n, err := (&NativeTun{tunFile: f, vnetHdr: true}).Read([][]byte{directBuf}, directSizes, offset)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || directSizes[0] != len(pkt) {
		t.Fatalf("direct Read = (%d, %d), want (1, %d)", n, directSizes[0], len(pkt))
	}
	if !bytes.Equal(directBuf[:offset-virtioNetHdrLen], bytes.Repeat([]byte{0xaa}, offset-virtioNetHdrLen)) {
		t.Fatal("direct Read modified headroom before virtio header")
	}
	if !bytes.Equal(directBuf[offset-virtioNetHdrLen:offset], wireHdr[:]) {
		t.Fatal("direct Read did not keep the virtio header in place")
	}
	directPacket := append([]byte{}, directBuf[offset:offset+directSizes[0]]...)

	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	// offset smaller than virtioNetHdrLen must fall back to readBuff and
	// still deliver the same packet at offset.
	const smallOffset = 8
	fallbackBuf := make([]byte, smallOffset+len(pkt))
	for i := 0; i < smallOffset; i++ {
		fallbackBuf[i] = 0xbb
	}
	fallbackSizes := make([]int, 1)
	n, err = (&NativeTun{tunFile: f, vnetHdr: true}).Read([][]byte{fallbackBuf}, fallbackSizes, smallOffset)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || fallbackSizes[0] != len(pkt) {
		t.Fatalf("fallback Read = (%d, %d), want (1, %d)", n, fallbackSizes[0], len(pkt))
	}
	if !bytes.Equal(fallbackBuf[:smallOffset], bytes.Repeat([]byte{0xbb}, smallOffset)) {
		t.Fatal("fallback Read modified headroom")
	}
	if !bytes.Equal(fallbackBuf[smallOffset:smallOffset+fallbackSizes[0]], directPacket) {
		t.Fatal("fallback Read payload differs from direct in-place read")
	}
}

func TestHandleVirtioReadGSOInPlaceMatchesStaging(t *testing.T) {
	tests := []struct {
		name  string
		hdr   virtioNetHdr
		pktIn []byte
	}{
		{
			"tcp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV4,
				gsoSize:    100,
				hdrLen:     40,
				csumStart:  20,
				csumOffset: 16,
			},
			tcp4Packet(ip4PortA, ip4PortB, 0x18, 200, 1),
		},
		{
			"tcp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_TCPV6,
				gsoSize:    100,
				hdrLen:     60,
				csumStart:  40,
				csumOffset: 16,
			},
			tcp6Packet(ip6PortA, ip6PortB, 0x18, 200, 1),
		},
		{
			"udp4",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     28,
				csumStart:  20,
				csumOffset: 6,
			},
			udp4Packet(ip4PortA, ip4PortB, 200),
		},
		{
			"udp6",
			virtioNetHdr{
				flags:      unix.VIRTIO_NET_HDR_F_NEEDS_CSUM,
				gsoType:    unix.VIRTIO_NET_HDR_GSO_UDP_L4,
				gsoSize:    100,
				hdrLen:     48,
				csumStart:  40,
				csumOffset: 6,
			},
			udp6Packet(ip6PortA, ip6PortB, 200),
		},
	}
	const outOffset = 16
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packet := tt.pktIn[offset:]
			var wireHdr [virtioNetHdrLen]byte
			if err := tt.hdr.encode(wireHdr[:]); err != nil {
				t.Fatal(err)
			}

			mkOut := func(first []byte) ([][]byte, []int) {
				out := make([][]byte, 8)
				out[0] = first
				for i := 1; i < len(out); i++ {
					out[i] = make([]byte, outOffset+len(packet))
				}
				return out, make([]int, len(out))
			}

			inStaging := make([]byte, virtioNetHdrLen+len(packet))
			copy(inStaging[:virtioNetHdrLen], wireHdr[:])
			copy(inStaging[virtioNetHdrLen:], packet)
			outStaging, sizesStaging := mkOut(make([]byte, outOffset+len(packet)))
			nStaging, errStaging := handleVirtioRead(inStaging, outStaging, sizesStaging, outOffset)

			inPlaceBuf := make([]byte, outOffset+len(packet))
			copy(inPlaceBuf[outOffset-virtioNetHdrLen:outOffset], wireHdr[:])
			copy(inPlaceBuf[outOffset:], packet)
			outInPlace, sizesInPlace := mkOut(inPlaceBuf)
			nInPlace, errInPlace := handleVirtioRead(inPlaceBuf[outOffset-virtioNetHdrLen:], outInPlace, sizesInPlace, outOffset)

			if (errStaging != nil) != (errInPlace != nil) {
				t.Fatalf("staging err=%v, in-place err=%v", errStaging, errInPlace)
			}
			if errStaging != nil {
				return
			}
			if nStaging != nInPlace {
				t.Fatalf("staging n=%d, in-place n=%d", nStaging, nInPlace)
			}
			for i := 0; i < nStaging; i++ {
				if sizesStaging[i] != sizesInPlace[i] {
					t.Fatalf("segment %d size: staging=%d, in-place=%d", i, sizesStaging[i], sizesInPlace[i])
				}
				gotStaging := outStaging[i][outOffset : outOffset+sizesStaging[i]]
				gotInPlace := outInPlace[i][outOffset : outOffset+sizesInPlace[i]]
				if !bytes.Equal(gotStaging, gotInPlace) {
					t.Fatalf("segment %d bytes differ between staging and in-place read", i)
				}
			}
		})
	}
}
