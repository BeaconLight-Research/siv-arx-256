package sivarx256

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestCrossLanguageKATAndTamper(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0x42
	}
	nonce := []byte("nonce-01")
	aad := []byte("associated-data")
	pt := []byte("hello post-quantum world")

	tag, ct := Seal(key, nonce, aad, pt)
	wantTag := "abf2c8d9ec0f84d97298be81ebaa7e3c127854a124e32c1797e8702df18d4214"
	wantCT := "1bf52f07de54f9f0cbc9d38d85db7cc6ed72b387a5358c64"
	if got := hex.EncodeToString(tag[:]); got != wantTag {
		t.Fatalf("tag mismatch: got %s want %s", got, wantTag)
	}
	if got := hex.EncodeToString(ct); got != wantCT {
		t.Fatalf("ct mismatch: got %s want %s", got, wantCT)
	}

	gotPT, ok := Open(key, nonce, aad, tag, ct)
	if !ok || !bytes.Equal(gotPT, pt) {
		t.Fatalf("open failed")
	}

	// Empty plaintext
	eTag, eCT := Seal(key, nonce, aad, nil)
	ePT, ok := Open(key, nonce, aad, eTag, eCT)
	if !ok || len(ePT) != 0 {
		t.Fatalf("empty roundtrip failed")
	}

	// 1-bit tamper rejection across tag and ciphertext
	for i := range tag {
		bad := tag
		bad[i] ^= 1
		if _, ok := Open(key, nonce, aad, bad, ct); ok {
			t.Fatalf("accepted tampered tag byte %d", i)
		}
	}
	for i := range ct {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 1
		if _, ok := Open(key, nonce, aad, tag, bad); ok {
			t.Fatalf("accepted tampered ct byte %d", i)
		}
	}

	// Nonce reuse independence
	tag2, ct2 := Seal(key, nonce, aad, []byte("hello post-quantum worle"))
	if tag2 == tag || bytes.Equal(ct2, ct) {
		t.Fatalf("nonce reuse did not produce independent tag/ct")
	}
}
