/-
  Nghttp2CodeCert — Pillar 2 Proofs: Frame DoS Budgets (H03 CONTINUATION, H04 Rapid Reset, H06 SETTINGS)
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | axioms <= {propext}
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.FrameDoSBudgets

namespace Nghttp2CodeCert.Proofs

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ConstellationCore.MemLayout

/-- H03 functional soundness: `h03StepContClean` satisfies Tier-1 `ContinuationBudgetSafe`
    even when the stream was already reset (`streamReset = true`). -/
theorem h03_step_cont_clean_sound (contSeen maxCont : Nat) (streamReset : Bool) :
    let r := h03StepContClean contSeen maxCont streamReset
    ContinuationBudgetSafe contSeen maxCont r.contNext r.accepted := by
  dsimp only [h03StepContClean]
  intro _ hLe
  cases hLt : decide (contSeen < maxCont) with
  | true =>
      have hLtP : contSeen < maxCont := of_decide_eq_true hLt
      refine ⟨Nat.succ_le_of_lt hLtP, ?_⟩
      intro hEq
      rw [hEq] at hLtP
      exact False.elim (Nat.lt_irrefl maxCont hLtP)
  | false =>
      exact ⟨hLe, fun _ => rfl⟩

/-- H03 operational invariant over `contSysClean`. -/
def ContInv (s : ContBudgetState) : Prop :=
  s.maxCont ≥ 1 ∧ s.contSeen ≤ s.maxCont ∧ s.overflowObserved = false

theorem h03_cont_sys_inv_preserved (maxCont : Nat) :
    InvPreserved (contSysClean maxCont) ContInv := by
  refine ⟨?_, ?_⟩
  · intro s hInit
    rcases hInit with ⟨hPos, rfl⟩
    exact ⟨hPos, Nat.zero_le maxCont, rfl⟩
  · intro s s' hInv hStep
    rcases hInv with ⟨hPos, hLe, hNoOv⟩
    cases hStep with
    | endHeaders =>
        exact ⟨hPos, Nat.zero_le s.maxCont, hNoOv⟩
    | recvCont streamReset =>
        have hSafe := h03_step_cont_clean_sound s.contSeen s.maxCont streamReset hPos hLe
        have hNextLe : (h03StepContClean s.contSeen s.maxCont streamReset).contNext ≤ s.maxCont := hSafe.1
        have hNotGt : ¬ ((h03StepContClean s.contSeen s.maxCont streamReset).contNext > s.maxCont) :=
          Nat.not_lt.mpr hNextLe
        have hDecFalse : decide ((h03StepContClean s.contSeen s.maxCont streamReset).contNext > s.maxCont) = false :=
          decide_eq_false hNotGt
        have hOv : (s.overflowObserved || decide ((h03StepContClean s.contSeen s.maxCont streamReset).contNext > s.maxCont)) = false := by
          rw [hNoOv, hDecFalse]; rfl
        exact ⟨hPos, hNextLe, hOv⟩

/-- H03 reachability safety: `contSeen <= maxCont` and `overflowObserved = false` on all reachable traces. -/
theorem h03_cont_sys_all_reachable_safe (maxCont : Nat) (s : ContBudgetState)
    (hReach : Reachable (contSysClean maxCont) s) :
    s.contSeen ≤ s.maxCont ∧ s.overflowObserved = false := by
  have hInv := inv_holds_all_reachable (contSysClean maxCont) ContInv
    (h03_cont_sys_inv_preserved maxCont) s hReach
  exact ⟨hInv.2.1, hInv.2.2⟩

/-- H04 functional soundness: `h04StepRstClean` satisfies Tier-1 `RapidResetBudgetSafe`. -/
theorem h04_step_rst_clean_sound (rstCnt rstBudget : Nat) :
    let r := h04StepRstClean rstCnt rstBudget
    RapidResetBudgetSafe rstCnt rstBudget r.rstNext r.accepted r.goawaySent := by
  dsimp only [h04StepRstClean]
  intro _ hLe
  cases hLt : decide (rstCnt < rstBudget) with
  | true =>
      have hLtP : rstCnt < rstBudget := of_decide_eq_true hLt
      refine ⟨Nat.succ_le_of_lt hLtP, ?_⟩
      intro hEq
      rw [hEq] at hLtP
      exact False.elim (Nat.lt_irrefl rstBudget hLtP)
  | false =>
      exact ⟨hLe, fun _ => ⟨rfl, rfl⟩⟩

/-- H04 operational invariant over `rstSysClean`. -/
def RstInv (s : RstBudgetState) : Prop :=
  s.rstBudget ≥ 1 ∧ s.rstCnt ≤ s.rstBudget ∧ s.budgetBreached = false

theorem h04_rst_sys_inv_preserved (rstBudget : Nat) :
    InvPreserved (rstSysClean rstBudget) RstInv := by
  refine ⟨?_, ?_⟩
  · intro s hInit
    rcases hInit with ⟨hPos, rfl⟩
    exact ⟨hPos, Nat.zero_le rstBudget, rfl⟩
  · intro s s' hInv hStep
    rcases hInv with ⟨hPos, hLe, hNoBr⟩
    cases hStep with
    | recvRst =>
        have hSafe := h04_step_rst_clean_sound s.rstCnt s.rstBudget hPos hLe
        have hNextLe : (h04StepRstClean s.rstCnt s.rstBudget).rstNext ≤ s.rstBudget := hSafe.1
        have hDecFalse : decide ((h04StepRstClean s.rstCnt s.rstBudget).rstNext > s.rstBudget) = false :=
          decide_eq_false (Nat.not_lt.mpr hNextLe)
        have hBr : (s.budgetBreached || decide ((h04StepRstClean s.rstCnt s.rstBudget).rstNext > s.rstBudget)) = false := by
          rw [hNoBr, hDecFalse]; rfl
        exact ⟨hPos, hNextLe, hBr⟩

/-- H04 reachability safety: Rapid Reset counter never breaches burst budget. -/
theorem h04_rst_sys_all_reachable_safe (rstBudget : Nat) (s : RstBudgetState)
    (hReach : Reachable (rstSysClean rstBudget) s) :
    s.rstCnt ≤ s.rstBudget ∧ s.budgetBreached = false := by
  have hInv := inv_holds_all_reachable (rstSysClean rstBudget) RstInv
    (h04_rst_sys_inv_preserved rstBudget) s hReach
  exact ⟨hInv.2.1, hInv.2.2⟩

/-- H06 functional soundness: `h06EvalSettingsClean` satisfies Tier-1 `SettingsCapSafe`,
    proving exact 6-byte alignment and `payloadBytes <= 6 * maxSettings` via `MemLayout.mulFitsBound_sound`. -/
theorem h06_eval_settings_clean_sound (payloadBytes maxSettings : Nat) :
    let r := h06EvalSettingsClean payloadBytes maxSettings
    SettingsCapSafe payloadBytes maxSettings r.nEntries r.accepted := by
  dsimp only [h06EvalSettingsClean]
  intro hAcc
  cases hAl : decide (payloadBytes % NGHTTP2_SETTINGS_ENTRY_BYTES = 0) with
  | false =>
      rw [hAl] at hAcc
      exact Bool.noConfusion hAcc
  | true =>
      rw [hAl] at hAcc
      cases hFit :
        (decide (payloadBytes / NGHTTP2_SETTINGS_ENTRY_BYTES ≤ maxSettings) &&
          mulFitsBound (payloadBytes / NGHTTP2_SETTINGS_ENTRY_BYTES)
            NGHTTP2_SETTINGS_ENTRY_BYTES
            (NGHTTP2_SETTINGS_ENTRY_BYTES * maxSettings)) with
      | false =>
          rw [hFit] at hAcc
          exact Bool.noConfusion hAcc
      | true =>
          have hMod : payloadBytes % 6 = 0 := of_decide_eq_true hAl
          have hEnt : payloadBytes / 6 ≤ maxSettings :=
            of_decide_eq_true (bool_and_left hFit)
          have hMulFit :
              mulFitsBound (payloadBytes / 6) 6 (6 * maxSettings) = true :=
            bool_and_right hFit
          have hDivEq : (payloadBytes / 6) * 6 = payloadBytes := by
            have hdm := Nat.div_add_mod payloadBytes 6
            rw [hMod, Nat.add_zero, Nat.mul_comm] at hdm
            exact hdm
          have hCurLeCap : payloadBytes / 6 ≤ 6 * maxSettings :=
            Nat.le_trans hEnt (Nat.le_mul_of_pos_left maxSettings (by decide))
          have hProdLe : (payloadBytes / 6) * 6 ≤ 6 * maxSettings :=
            mulFitsBound_sound hCurLeCap hMulFit
          have hBytesLe : payloadBytes ≤ 6 * maxSettings := by
            rw [← hDivEq]
            exact hProdLe
          exact ⟨hMod, hDivEq, hEnt, hBytesLe⟩

/-- H06 oversized SETTINGS rejection: any aligned frame with `nEntries > maxSettings` triggers ENHANCE_YOUR_CALM. -/
theorem h06_oversized_settings_rejected (nEntries maxSettings : Nat) (hOver : maxSettings < nEntries) :
    let r := h06EvalSettingsClean (6 * nEntries) maxSettings
    r.accepted = false ∧ r.enhanceYourCalm = true := by
  dsimp only [h06EvalSettingsClean]
  have hMod : (6 * nEntries) % NGHTTP2_SETTINGS_ENTRY_BYTES = 0 := Nat.mul_mod_right 6 nEntries
  have hAl : decide ((6 * nEntries) % NGHTTP2_SETTINGS_ENTRY_BYTES = 0) = true := decide_eq_true hMod
  have hDiv : (6 * nEntries) / NGHTTP2_SETTINGS_ENTRY_BYTES = nEntries := Nat.mul_div_right nEntries (by decide)
  have hNotLe : ¬ ((6 * nEntries) / NGHTTP2_SETTINGS_ENTRY_BYTES ≤ maxSettings) := by
    rw [hDiv]
    exact Nat.not_le.mpr hOver
  have hFitFalse : decide ((6 * nEntries) / NGHTTP2_SETTINGS_ENTRY_BYTES ≤ maxSettings) = false :=
    decide_eq_false hNotLe
  rw [hAl, hFitFalse]
  exact ⟨rfl, rfl⟩

/-- H06 MemLayout alignment helper: `alignPad` to 6-byte SETTINGS entry granularity is always a multiple of 6. -/
theorem h06_settings_align_mod_zero (nbytes : Nat) :
    alignPad nbytes NGHTTP2_SETTINGS_ENTRY_BYTES % NGHTTP2_SETTINGS_ENTRY_BYTES = 0 :=
  alignPad_mod_zero nbytes NGHTTP2_SETTINGS_ENTRY_BYTES (by decide)

end Nghttp2CodeCert.Proofs
