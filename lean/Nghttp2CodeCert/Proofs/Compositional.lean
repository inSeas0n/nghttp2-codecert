/-
  Nghttp2CodeCert — Pillar 5 Proofs: Compositional 6-CVE + RFC 9113 Safety (H09),
  Anti-Goodhart Dual TCB Dominance (H10), & ConstellationCore v2.0.0 Canon Bridges
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | axioms <= {propext}
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Proofs.SessionTerminationProofs
import Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs
import Nghttp2CodeCert.Proofs.StreamConservationProofs
import Nghttp2CodeCert.Proofs.FlowControlAndIdsProofs

namespace Nghttp2CodeCert.Proofs

open Nghttp2CodeCert.Spec
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open ConstellationCore.BugCert

/-- H09 Master Compositional Security Theorem for `nghttp2/nghttp2 v1.72.0`:
    simultaneously guarantees all eight Tier-1 invariants (H01-H06 CVEs + M01-M02 RFC 9113)
    for arbitrary session parameters. -/
theorem master_nghttp2_v172_security_safe
    (terminated : Bool) (frameLen maxFrameSize : Nat) (malformedTypeSize : Bool)
    (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat)
    (contSeen maxCont : Nat) (streamReset : Bool)
    (rstCnt rstBudget : Nat)
    (created live freed pend : Nat) (closeCbFatal : Bool)
    (payloadBytes maxSettings : Nat)
    (win inc : Nat)
    (lastSid sid : Nat) :
    let r1 := h01EvalFrameClean terminated frameLen maxFrameSize malformedTypeSize
    let r2 := h02EvalUpgradeClean isUpgrade hasCl hasTe keepAlive clVal
    let r3 := h03StepContClean contSeen maxCont streamReset
    let r4 := h04StepRstClean rstCnt rstBudget
    let r5 := h05TeardownClean live freed pend closeCbFatal
    let r6 := h06EvalSettingsClean payloadBytes maxSettings
    let r7 := m01WindowUpdateClean win inc
    let r8 := m02AcceptClientStreamClean lastSid sid
    PostTermFrameSafe terminated r1.frameAccepted r1.assertCrash frameLen maxFrameSize ∧
    UpgradeKeepAliveSafe isUpgrade hasCl hasTe keepAlive r2.fwdKeepAlive r2.bodyDesync clVal ∧
    ContinuationBudgetSafe contSeen maxCont r3.contNext r3.accepted ∧
    RapidResetBudgetSafe rstCnt rstBudget r4.rstNext r4.accepted r4.goawaySent ∧
    StreamLeakConservation created live freed pend r5.liveNext r5.freedNext r5.pendNext ∧
    SettingsCapSafe payloadBytes maxSettings r6.nEntries r6.accepted ∧
    FlowWindowSafe win inc r7.winNext r7.accepted ∧
    ClientStreamIdSafe lastSid sid r8.accepted :=
  ⟨h01_eval_frame_clean_sound terminated frameLen maxFrameSize malformedTypeSize,
   h02_eval_upgrade_clean_sound isUpgrade hasCl hasTe keepAlive clVal,
   h03_step_cont_clean_sound contSeen maxCont streamReset,
   h04_step_rst_clean_sound rstCnt rstBudget,
   h05_teardown_clean_sound created live freed pend closeCbFatal,
   h06_eval_settings_clean_sound payloadBytes maxSettings,
   m01_window_update_clean_sound win inc,
   m02_accept_client_stream_clean_sound lastSid sid⟩

/-- H10 Anti-Goodhart Dual TCB Dominance: enforcing `tier1 / ownedTotal <= 5%` strictly
    dominates the vendor-inclusive ratio `tier1 / (ownedTotal + vendorLoc) < 5%` whenever `vendorLoc > 0`. -/
theorem p5_dual_tcb_ex_vendor_dominates_inclusive (tier1 ownedTotal vendorLoc : Nat)
    (hEx : tier1 * 100 ≤ 5 * ownedTotal) (hVendorPos : 0 < vendorLoc) :
    tier1 * 100 < 5 * (ownedTotal + vendorLoc) := by
  have h5Pos : 0 < 5 * vendorLoc := Nat.mul_pos (by decide) hVendorPos
  have hAdd : 5 * ownedTotal < 5 * ownedTotal + 5 * vendorLoc :=
    Nat.lt_add_of_pos_right h5Pos
  rw [← Nat.mul_add] at hAdd
  exact Nat.lt_of_le_of_lt hEx hAdd

/-- H10 Anti-Goodhart Vendor Dilution Counterexample Witness:
    a 100-LOC Tier-1 spec over 1,000 owned LOC breaches 5% (`10%`), even though adding a 7,131-LOC
    vendored canon dilutes the inclusive ratio to `1.23% <= 5%`. -/
theorem p5_anti_goodhart_vendor_dilution_witness :
    ¬ (100 * 100 ≤ 5 * 1000) ∧ (100 * 100 ≤ 5 * (1000 + 7131)) :=
  ⟨by decide, by decide⟩

/-- P5 `ConstellationCore.PairwiseWitness` bridge: all 8 bug-injection slot indices `[1..8]` are pairwise distinct. -/
def ng2BugSlotIds : List Nat := [1, 2, 3, 4, 5, 6, 7, 8]

theorem p5_bug_slots_pairwise_distinct :
    ∀ (i j : Nat) (hi : i < ng2BugSlotIds.length) (hj : j < ng2BugSlotIds.length),
      i < j → decide (ng2BugSlotIds[i] ≠ ng2BugSlotIds[j]) = true :=
  checkAllNatPairs_sound (fun a b => decide (a ≠ b)) ng2BugSlotIds (by decide)

/-- P5 `ConstellationCore.CertComb.checkAllZip` bridge: exact boolean parity zip implies length equality
    and pointwise bit agreement across golden vectors. -/
theorem p5_parity_zip_exact_agreement (leanBits c11Bits : List Bool)
    (hZip : checkAllZip (fun a b => decide (a = b)) leanBits c11Bits = true) :
    leanBits.length = c11Bits.length ∧
    ∀ (i : Nat) (hi : i < leanBits.length) (hj : i < c11Bits.length),
      leanBits[i] = c11Bits[i] := by
  refine ⟨checkAllZip_length (fun a b => decide (a = b)) leanBits c11Bits hZip, ?_⟩
  intro i hi hj
  have hPair := (checkAllZip_sound (fun a b => decide (a = b)) leanBits c11Bits hZip).2 i hi hj
  exact of_decide_eq_true hPair

/-- P5 `ConstellationCore.WireJson.Golden` + `ByteSec` bridge: JSON-safe ASCII byte lists contain no raw CR/LF. -/
theorem p5_wire_json_no_raw_crlf :
    ∀ (bs : List Nat), ConstellationCore.WireJson.Golden.checkJsonSafeBytes bs = true →
      ∀ b, b ∈ bs → b ≠ 13 ∧ b ≠ 10 := by
  intro bs
  induction bs with
  | nil =>
      intro _ b hb
      cases hb
  | cons x xs ih =>
      intro hSafe b hb
      dsimp only [ConstellationCore.WireJson.Golden.checkJsonSafeBytes] at hSafe
      have hRest : ConstellationCore.WireJson.Golden.checkJsonSafeBytes xs = true :=
        bool_and_right hSafe
      have hHeadAll := bool_and_left hSafe
      have hHead123 := bool_and_left hHeadAll
      have hHead12 := bool_and_left hHead123
      have hGe32 : 32 ≤ x := of_decide_eq_true (bool_and_left hHead12)
      cases hb with
      | head =>
          refine ⟨?_, ?_⟩
          · intro h13
            rw [h13] at hGe32
            exact Nat.not_le.mpr (by decide : 13 < 32) hGe32
          · intro h10
            rw [h10] at hGe32
            exact Nat.not_le.mpr (by decide : 10 < 32) hGe32
      | tail _ hMem =>
          exact ih hRest b hMem

/-- P5 `ConstellationCore.BugCert` live slot-summary helper computing each clause dynamically from Tier-2 models. -/
def ng2SlotClause (ok : Bool) (code : Nat) : ClauseResult :=
  match ok with
  | true => .pass
  | false => .fail code

/-- Live computed 8-slot summary evaluating every Tier-2 clean model on concrete witness inputs (0 hardcoded `.pass`). -/
def ng2LiveBugCertSlots : List SlotSummary :=
  [ { slotId := 1, clauses := [ng2SlotClause (!((h01EvalFrameClean true 1 16384 true).assertCrash)) 101] }
  , { slotId := 2, clauses := [ng2SlotClause ((h02EvalUpgradeClean true true false true 64).rejected) 102] }
  , { slotId := 3, clauses := [ng2SlotClause (!((h03StepContClean 8 8 true).accepted)) 103] }
  , { slotId := 4, clauses := [ng2SlotClause ((h04StepRstClean 1000 1000).goawaySent) 104] }
  , { slotId := 5, clauses := [ng2SlotClause (decide ((h05TeardownClean 1 0 1 true).pendNext = 0)) 105] }
  , { slotId := 6, clauses := [ng2SlotClause (!((h06EvalSettingsClean (6 * 64) 32).accepted)) 106] }
  , { slotId := 7, clauses := [ng2SlotClause (!((m01WindowUpdateClean 2147483647 1).accepted)) 107] }
  , { slotId := 8, clauses := [ng2SlotClause (!((m02AcceptClientStreamClean 5 3).accepted)) 108] }
  ]

theorem p5_bugcert_all_slots_verified :
    allSlotsPass ng2LiveBugCertSlots = true := by
  decide

end Nghttp2CodeCert.Proofs
