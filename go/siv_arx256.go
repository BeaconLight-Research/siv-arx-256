// Package sivarx256 implements SIV-ARX-256 (The BeaconLight Lock):
// zero-dependency post-quantum misuse-resistant AEAD in pure Go.
// Byte-for-byte parity with Rust, C99, Python, and JavaScript.
// Dual-licensed: Apache-2.0 OR MIT · BeaconLight Research.
//
// Security Notice: Open research & reference implementation (external audit pending).
package sivarx256

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

var rc = [20]uint64{
	0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89,
	0x452821e638d01377, 0xbe5466cf34e90c6c, 0xc0ac29b7c97c50dd, 0x3f84d5b5b5470917,
	0x9216d5d98979fb1b, 0xd1310ba698dfb5ac, 0x2ffd72dbd01adfb7, 0xb8e1afed6a267e96,
	0xba7c9045f12c7f99, 0x24a19947b3916cf7, 0x0801f2e2858efc16, 0x636920d871574e69,
	0xa458fea3f4933d7e, 0x0d95748f728eb658, 0x718bcd5882154aee, 0x7b54a41dc25a59b5,
}

var iv = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

func quarter(a, b, c, d *uint64) {
	*a += *b
	*d = bits.RotateLeft64(*d^*a, 32)
	*c += *d
	*b = bits.RotateLeft64(*b^*c, 24)
	*a += *b
	*d = bits.RotateLeft64(*d^*a, 16)
	*c += *d
	*b = bits.RotateLeft64(*b^*c, 63)
}

func permute20(st *[8]uint64) {
	for _, r := range rc {
		st[0] ^= r
		quarter(&st[0], &st[2], &st[4], &st[6])
		quarter(&st[1], &st[3], &st[5], &st[7])
		quarter(&st[0], &st[3], &st[5], &st[6])
		quarter(&st[1], &st[2], &st[4], &st[7])
	}
}

func absorb(st *[8]uint64, domain uint64, data []byte) {
	st[7] ^= domain
	permute20(st)
	var blk [32]byte
	for i := 0; i < len(data); i += 32 {
		blk = [32]byte{}
		take := len(data) - i
		if take > 32 {
			take = 32
		}
		copy(blk[:take], data[i:i+take])
		if take < 32 {
			blk[take] = 0x80
		}
		for w := 0; w < 4; w++ {
			st[w] ^= binary.LittleEndian.Uint64(blk[w*8 : (w+1)*8])
		}
		permute20(st)
	}
	st[6] ^= uint64(len(data))
	permute20(st)
}

func initKey(key [32]byte) [8]uint64 {
	st := iv
	for w := 0; w < 4; w++ {
		kw := binary.LittleEndian.Uint64(key[w*8 : (w+1)*8])
		st[w] ^= kw
		st[w+4] ^= bits.RotateLeft64(kw, 17)
	}
	permute20(&st)
	return st
}

func computeTag(key [32]byte, nonce, aad, pt []byte) [32]byte {
	st := initKey(key)
	absorb(&st, 0x01, nonce)
	absorb(&st, 0x02, aad)
	absorb(&st, 0x03, pt)
	var tag [32]byte
	for w := 0; w < 4; w++ {
		binary.LittleEndian.PutUint64(tag[w*8:(w+1)*8], st[w])
	}
	return tag
}

func xorKeystream(key [32]byte, tag [32]byte, in []byte) []byte {
	st := initKey(key)
	absorb(&st, 0x04, tag[:])
	out := make([]byte, len(in))
	var blk [32]byte
	var ctr uint64
	for i := 0; i < len(in); i += 32 {
		ks := st
		ks[5] ^= ctr
		permute20(&ks)
		for w := 0; w < 4; w++ {
			binary.LittleEndian.PutUint64(blk[w*8:(w+1)*8], ks[w])
		}
		take := len(in) - i
		if take > 32 {
			take = 32
		}
		for j := 0; j < take; j++ {
			out[i+j] = in[i+j] ^ blk[j]
		}
		ctr++
	}
	return out
}

// Seal encrypts and authenticates plaintext with SIV-ARX-256.
func Seal(key [32]byte, nonce, aad, plaintext []byte) (tag [32]byte, ciphertext []byte) {
	tag = computeTag(key, nonce, aad, plaintext)
	ciphertext = xorKeystream(key, tag, plaintext)
	return tag, ciphertext
}

// Open verifies and decrypts ciphertext. Returns (nil, false) on any tamper.
func Open(key [32]byte, nonce, aad []byte, tag [32]byte, ciphertext []byte) ([]byte, bool) {
	pt := xorKeystream(key, tag, ciphertext)
	expected := computeTag(key, nonce, aad, pt)
	if subtle.ConstantTimeCompare(expected[:], tag[:]) != 1 {
		for i := range pt {
			pt[i] = 0
		}
		return nil, false
	}
	return pt, true
}
