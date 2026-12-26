/-
  Nghttp2CodeCert — Pillar 4 Proofs: RFC 9113 Flow Control (M01) & Odd Client Stream IDs (M02)
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | axioms <= {propext}
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.FlowControlAndIds

namespace Nghttp2CodeCert.Proofs

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ConstellationCore.ByteSec

/-- Helper: `win ≤ cap - inc` and `inc ≤ cap` imply `win + inc ≤ cap`. -/
private theorem add_le_of_le_sub {win inc cap : Nat} (hInc : inc ≤ cap) (hSub : win ≤ cap - inc) :
    win + inc ≤ cap := by
  have h := Nat.add_le_add_right hSub inc
  rw [Nat.sub_add_cancel hInc] at h
  exact h

/-- M01 functional soundness: `m01WindowUpdateClean` satisfies Tier-1 `FlowWindowSafe` universally. -/
theorem m01_window_update_clean_sound (win inc : Nat) :
    let r := m01WindowUpdateClean win inc
    FlowWindowSafe win inc r.winNext r.accepted := by
  dsimp only [m01WindowUpdateClean]
  intro hWinLe
  cases hZero : decide (inc = 0) with
  | true =>
      exact ⟨hWinLe, fun h => Bool.noConfusion h, fun _ => rfl⟩
  | false =>
      have hIncPos : inc ≥ 1 := Nat.pos_of_ne_zero (of_decide_eq_false hZero)
      cases hIncCap : decide (inc ≤ NGHTTP2_MAX_WINDOW_SIZE) with
      | false =>
          exact ⟨hWinLe, fun h => Bool.noConfusion h, fun _ => rfl⟩
      | true =>
          have hIncLe : inc ≤ NGHTTP2_MAX_WINDOW_SIZE := of_decide_eq_true hIncCap
          cases hFit : decide (win ≤ NGHTTP2_MAX_WINDOW_SIZE - inc) with
          | true =>
              have hSumLe : win + inc ≤ NGHTTP2_MAX_WINDOW_SIZE :=
                add_le_of_le_sub hIncLe (of_decide_eq_true hFit)
              exact ⟨hSumLe, fun _ => ⟨hIncPos, hSumLe, rfl⟩, fun h => Bool.noConfusion h⟩
          | false =>
              exact ⟨hWinLe, fun h => Bool.noConfusion h, fun _ => rfl⟩

/-- M01 bridges directly to `ConstellationCore.ByteSec.noOverflowWindow`. -/
theorem m01_accepted_implies_no_overflow_window (win inc : Nat) (hWinLe : win ≤ NGHTTP2_MAX_WINDOW_SIZE)
    (hAcc : (m01WindowUpdateClean win inc).accepted = true) :
    noOverflowWindow win inc NGHTTP2_MAX_WINDOW_SIZE := by
  have hSafe := m01_window_update_clean_sound win inc hWinLe
  have hA := hSafe.2.1 hAcc
  have hSumLe : win + inc ≤ NGHTTP2_MAX_WINDOW_SIZE := hA.2.1
  have hIncLe : inc ≤ NGHTTP2_MAX_WINDOW_SIZE := Nat.le_trans (Nat.le_add_left inc win) hSumLe
  exact ⟨hWinLe, hIncLe, hSumLe⟩

/-- M01 operational invariant over `flowWinSysClean`. -/
def FlowWinInv (s : FlowWinState) : Prop :=
  s.win ≤ NGHTTP2_MAX_WINDOW_SIZE ∧ s.overflowed = false

theorem m01_flow_win_sys_inv_preserved (initWin : Nat) :
    InvPreserved (flowWinSysClean initWin) FlowWinInv := by
  refine ⟨?_, ?_⟩
  · intro s hInit
    rcases hInit with ⟨hLe, rfl⟩
    exact ⟨hLe, rfl⟩
  · intro s s' hInv hStep
    rcases hInv with ⟨hLe, hNoOv⟩
    cases hStep with
    | update inc =>
        have hSafe := m01_window_update_clean_sound s.win inc hLe
        have hNextLe : (m01WindowUpdateClean s.win inc).winNext ≤ NGHTTP2_MAX_WINDOW_SIZE := hSafe.1
        have hDecFalse : decide ((m01WindowUpdateClean s.win inc).winNext > NGHTTP2_MAX_WINDOW_SIZE) = false :=
          decide_eq_false (Nat.not_lt.mpr hNextLe)
        have hOv : (s.overflowed || decide ((m01WindowUpdateClean s.win inc).winNext > NGHTTP2_MAX_WINDOW_SIZE)) = false := by
          rw [hNoOv, hDecFalse]; rfl
        exact ⟨hNextLe, hOv⟩

/-- M01 reachability safety: connection/stream window remains within `[0, 2^31 - 1]` on all traces. -/
theorem m01_flow_win_all_reachable_safe (initWin : Nat) (s : FlowWinState)
    (hReach : Reachable (flowWinSysClean initWin) s) :
    s.win ≤ NGHTTP2_MAX_WINDOW_SIZE ∧ s.overflowed = false :=
  inv_holds_all_reachable (flowWinSysClean initWin) FlowWinInv
    (m01_flow_win_sys_inv_preserved initWin) s hReach

/-- M02 functional soundness: `m02AcceptClientStreamClean` satisfies Tier-1 `ClientStreamIdSafe`. -/
theorem m02_accept_client_stream_clean_sound (lastSid sid : Nat) :
    let r := m02AcceptClientStreamClean lastSid sid
    ClientStreamIdSafe lastSid sid r.accepted := by
  dsimp only [m02AcceptClientStreamClean]
  intro hAcc
  cases hVal :
    (decide (sid ≥ 1) && decide (sid ≤ NGHTTP2_MAX_WINDOW_SIZE) &&
      decide (sid % 2 = 1) && decide (lastSid < sid)) with
  | false =>
      rw [hVal] at hAcc
      exact Bool.noConfusion hAcc
  | true =>
      have h123 : decide (sid ≥ 1) && decide (sid ≤ NGHTTP2_MAX_WINDOW_SIZE) && decide (sid % 2 = 1) = true :=
        bool_and_left hVal
      have hMono : lastSid < sid := of_decide_eq_true (bool_and_right hVal)
      have h12 : decide (sid ≥ 1) && decide (sid ≤ NGHTTP2_MAX_WINDOW_SIZE) = true :=
        bool_and_left h123
      have hOdd : sid % 2 = 1 := of_decide_eq_true (bool_and_right h123)
      have hPos : sid ≥ 1 := of_decide_eq_true (bool_and_left h12)
      have hCap : sid ≤ NGHTTP2_MAX_WINDOW_SIZE := of_decide_eq_true (bool_and_right h12)
      exact ⟨hPos, hCap, hOdd, hMono⟩

/-- Helper: adding 1 to an odd Nat produces an even Nat. -/
private theorem succ_mod_two_of_odd {n : Nat} (hOdd : n % 2 = 1) : (n + 1) % 2 = 0 := by
  rw [Nat.add_mod, hOdd]

/-- M02 RFC 9113 strict odd spacing theorem (H08): two consecutive accepted client streams satisfy
    `s2 > lastSid` and `s2 - s1 ≥ 2`. -/
theorem m02_two_accepted_client_streams_step_two (lastSid s1 s2 : Nat)
    (h1 : (m02AcceptClientStreamClean lastSid s1).accepted = true)
    (h2 : (m02AcceptClientStreamClean s1 s2).accepted = true) :
    s2 > lastSid ∧ s2 - s1 ≥ 2 := by
  have hs1 := m02_accept_client_stream_clean_sound lastSid s1 h1
  have hs2 := m02_accept_client_stream_clean_sound s1 s2 h2
  have hLt1 : lastSid < s1 := hs1.2.2.2
  have hLt2 : s1 < s2 := hs2.2.2.2
  have hOdd1 : s1 % 2 = 1 := hs1.2.2.1
  have hOdd2 : s2 % 2 = 1 := hs2.2.2.1
  have hLe1 : s1 + 1 ≤ s2 := Nat.succ_le_of_lt hLt2
  have hNe : s1 + 1 ≠ s2 := by
    intro hEq
    have hEven : (s1 + 1) % 2 = 0 := succ_mod_two_of_odd hOdd1
    rw [hEq, hOdd2] at hEven
    exact Nat.noConfusion hEven
  have hLtSucc : s1 + 1 < s2 := Nat.lt_of_le_of_ne hLe1 hNe
  have hLe2 : s1 + 2 ≤ s2 := Nat.succ_le_of_lt hLtSucc
  have hDiff : 2 ≤ s2 - s1 := by
    have hSub := Nat.sub_le_sub_right hLe2 s1
    rw [Nat.add_comm s1 2, Nat.add_sub_cancel] at hSub
    exact hSub
  exact ⟨Nat.lt_trans hLt1 hLt2, hDiff⟩

end Nghttp2CodeCert.Proofs
