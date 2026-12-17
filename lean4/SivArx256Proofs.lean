import Std.Tactic.BVDecide

/-
  BeaconLight Research — SIV-ARX-256 Formal Proofs (Lean 4)
  Zero sorry, zero custom axioms (Lean 4 core Std only).

  Proves:
    1. `xor_byte_involutive`: single-byte XOR keystream involution.
    2. `xorBytes_roundtrip`: exact decrypt-after-encrypt round-trip invertibility
       for arbitrary-length byte streams `pt` and keystreams `ks`.
    3. `xorBytes_length`: keystream encryption preserves message length exactly.
-/

def xorBytes (a b : List UInt8) : List UInt8 :=
  List.zipWith (· ^^^ ·) a b

theorem xor_byte_involutive (p k : UInt8) : (p ^^^ k) ^^^ k = p := by
  bv_decide

theorem xorBytes_roundtrip :
    ∀ (pt ks : List UInt8), pt.length = ks.length → xorBytes (xorBytes pt ks) ks = pt
  | [], [], _ => rfl
  | p :: ps, k :: ks, h => by
      simp only [xorBytes, List.zipWith_cons_cons]
      have hlen : ps.length = ks.length := by
        simpa [List.length] using h
      rw [xor_byte_involutive p k]
      congr 1
      exact xorBytes_roundtrip ps ks hlen

theorem xorBytes_length :
    ∀ (pt ks : List UInt8), pt.length = ks.length → (xorBytes pt ks).length = pt.length
  | [], [], _ => rfl
  | _ :: ps, _ :: ks, h => by
      simp only [xorBytes, List.zipWith_cons_cons, List.length]
      have hlen : ps.length = ks.length := by
        simpa [List.length] using h
      exact congrArg Nat.succ (xorBytes_length ps ks hlen)

#print axioms xorBytes_roundtrip
#print axioms xorBytes_length
