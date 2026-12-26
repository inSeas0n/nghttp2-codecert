/-
  Nghttp2CodeCert — Palomar Multi-Kernel Challenge Contract
  Pinned 1:1 with comparator.json theorem_names (axioms <= {propext}).
-/
import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.Proofs
open Nghttp2CodeCert.BugInjection
open ConstellationCore.Protocol

-- Mirror headline theorem types across all 5 Pillars (P1-P5) + BugInjection Disproofs

example (terminated : Bool) (frameLen maxFrameSize : Nat) (malformedTypeSize : Bool) :
    let r := h01EvalFrameClean terminated frameLen maxFrameSize malformedTypeSize
    PostTermFrameSafe terminated r.frameAccepted r.assertCrash frameLen maxFrameSize :=
  h01_eval_frame_clean_sound terminated frameLen maxFrameSize malformedTypeSize

example (maxFrameSize : Nat) (s : TermSessionState)
    (hReach : Reachable (termSysClean maxFrameSize) s) :
    PostTermFrameSafe s.terminated s.lastAccepted s.assertCrash s.lastFrameLen s.maxFrameSize :=
  h01_term_sys_all_reachable_safe maxFrameSize s hReach

example (len : Nat) (hLt : len < 16777216) :
    ng2DecodeFrameLen24 ((len / 65536) % 256) ((len / 256) % 256) (len % 256) = some len :=
  h01_wire_len24_roundtrip len hLt

example (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) :
    let r := h02EvalUpgradeClean isUpgrade hasCl hasTe keepAlive clVal
    UpgradeKeepAliveSafe isUpgrade hasCl hasTe keepAlive r.fwdKeepAlive r.bodyDesync clVal :=
  h02_eval_upgrade_clean_sound isUpgrade hasCl hasTe keepAlive clVal

example (contSeen maxCont : Nat) (streamReset : Bool) :
    let r := h03StepContClean contSeen maxCont streamReset
    ContinuationBudgetSafe contSeen maxCont r.contNext r.accepted :=
  h03_step_cont_clean_sound contSeen maxCont streamReset

example (maxCont : Nat) (s : ContBudgetState) (hReach : Reachable (contSysClean maxCont) s) :
    s.contSeen ≤ s.maxCont ∧ s.overflowObserved = false :=
  h03_cont_sys_all_reachable_safe maxCont s hReach

example (rstCnt rstBudget : Nat) :
    let r := h04StepRstClean rstCnt rstBudget
    RapidResetBudgetSafe rstCnt rstBudget r.rstNext r.accepted r.goawaySent :=
  h04_step_rst_clean_sound rstCnt rstBudget

example (rstBudget : Nat) (s : RstBudgetState) (hReach : Reachable (rstSysClean rstBudget) s) :
    s.rstCnt ≤ s.rstBudget ∧ s.budgetBreached = false :=
  h04_rst_sys_all_reachable_safe rstBudget s hReach

example (created live freed pend : Nat) (closeCbFatal : Bool) :
    let r := h05TeardownClean live freed pend closeCbFatal
    StreamLeakConservation created live freed pend r.liveNext r.freedNext r.pendNext :=
  h05_teardown_clean_sound created live freed pend closeCbFatal

example (created initPend : Nat) (s : StreamMemState)
    (hReach : Reachable (streamMemSysClean created initPend) s) :
    s.live + s.freed = s.created ∧ s.pend ≤ s.live ∧ s.leaked = false ∧
    (s.live = 0 → s.pend = 0 ∧ s.freed = s.created) :=
  h05_stream_mem_all_reachable_safe created initPend s hReach

example (payloadBytes maxSettings : Nat) :
    let r := h06EvalSettingsClean payloadBytes maxSettings
    SettingsCapSafe payloadBytes maxSettings r.nEntries r.accepted :=
  h06_eval_settings_clean_sound payloadBytes maxSettings

example (win inc : Nat) :
    let r := m01WindowUpdateClean win inc
    FlowWindowSafe win inc r.winNext r.accepted :=
  m01_window_update_clean_sound win inc

example (lastSid s1 s2 : Nat)
    (h1 : (m02AcceptClientStreamClean lastSid s1).accepted = true)
    (h2 : (m02AcceptClientStreamClean s1 s2).accepted = true) :
    s2 > lastSid ∧ s2 - s1 ≥ 2 :=
  m02_two_accepted_client_streams_step_two lastSid s1 s2 h1 h2

example (tier1 ownedTotal vendorLoc : Nat)
    (hEx : tier1 * 100 ≤ 5 * ownedTotal) (hVendorPos : 0 < vendorLoc) :
    tier1 * 100 < 5 * (ownedTotal + vendorLoc) :=
  p5_dual_tcb_ex_vendor_dominates_inclusive tier1 ownedTotal vendorLoc hEx hVendorPos

example :
    Reachable (termSysReverted Historical.H01.maxFrame) Historical.H01.stateAfterCrashReverted ∧
    ¬ PostTermFrameSafe Historical.H01.stateAfterCrashReverted.terminated
        Historical.H01.stateAfterCrashReverted.lastAccepted
        Historical.H01.stateAfterCrashReverted.assertCrash
        Historical.H01.stateAfterCrashReverted.lastFrameLen
        Historical.H01.stateAfterCrashReverted.maxFrameSize :=
  Historical.H01.buggy_reach_crash

-- Axiom pins (1:1 with comparator.json theorem_names)

/-- info: 'Nghttp2CodeCert.BugInjection.all_eight_bugs_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.all_eight_bugs_disproved

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H01.buggy_reach_crash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H01.buggy_reach_crash

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H01.clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H01.clean_accepts_benign

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H01.clean_rejects_post_term_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H01.clean_rejects_post_term_attack

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H01.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H01.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H02.buggy_te_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H02.buggy_te_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H02.clean_accepts_benign_get' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H02.clean_accepts_benign_get

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H02.clean_rejects_upgrade_cl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H02.clean_rejects_upgrade_cl

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H02.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H02.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H03.buggy_reach_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H03.buggy_reach_overflow

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H03.clean_accepts_within_budget' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H03.clean_accepts_within_budget

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H03.clean_rejects_over_budget_reset' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H03.clean_rejects_over_budget_reset

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H03.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H03.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H04.buggy_reach_breach' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H04.buggy_reach_breach

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H04.clean_accepts_benign_rst' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H04.clean_accepts_benign_rst

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H04.clean_triggers_goaway_at_budget' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H04.clean_triggers_goaway_at_budget

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H04.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H04.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H05.buggy_reach_leak' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H05.buggy_reach_leak

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H05.clean_conserves_nonfatal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H05.clean_conserves_nonfatal

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H05.clean_conserves_fatal_cb' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H05.clean_conserves_fatal_cb

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H05.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H05.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H06.clean_accepts_benign_settings' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H06.clean_accepts_benign_settings

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H06.clean_rejects_flood_settings' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H06.clean_rejects_flood_settings

/-- info: 'Nghttp2CodeCert.BugInjection.Historical.H06.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Historical.H06.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M01.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M01.buggy_reach_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M01.buggy_reach_overflow

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M01.clean_accepts_benign_update' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M01.clean_accepts_benign_update

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M01.clean_rejects_overflow_update' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M01.clean_rejects_overflow_update

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M01.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M01.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M02.buggy_not_safe

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M02.clean_accepts_monotonic_odd' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M02.clean_accepts_monotonic_odd

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M02.clean_rejects_replayed_lower_odd' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M02.clean_rejects_replayed_lower_odd

/-- info: 'Nghttp2CodeCert.BugInjection.Mutants.M02.clean_ne_buggy' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.BugInjection.Mutants.M02.clean_ne_buggy

/-- info: 'Nghttp2CodeCert.Proofs.master_nghttp2_v172_security_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.master_nghttp2_v172_security_safe

/-- info: 'Nghttp2CodeCert.Proofs.p5_dual_tcb_ex_vendor_dominates_inclusive' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_dual_tcb_ex_vendor_dominates_inclusive

/-- info: 'Nghttp2CodeCert.Proofs.p5_anti_goodhart_vendor_dilution_witness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_anti_goodhart_vendor_dilution_witness

/-- info: 'Nghttp2CodeCert.Proofs.p5_bug_slots_pairwise_distinct' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_bug_slots_pairwise_distinct

/-- info: 'Nghttp2CodeCert.Proofs.p5_parity_zip_exact_agreement' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_parity_zip_exact_agreement

/-- info: 'Nghttp2CodeCert.Proofs.p5_wire_json_no_raw_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_wire_json_no_raw_crlf

/-- info: 'Nghttp2CodeCert.Proofs.p5_bugcert_all_slots_verified' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.p5_bugcert_all_slots_verified

/-- info: 'Nghttp2CodeCert.Proofs.m01_window_update_clean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m01_window_update_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.m01_accepted_implies_no_overflow_window' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m01_accepted_implies_no_overflow_window

/-- info: 'Nghttp2CodeCert.Proofs.m01_flow_win_sys_inv_preserved' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m01_flow_win_sys_inv_preserved

/-- info: 'Nghttp2CodeCert.Proofs.m01_flow_win_all_reachable_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m01_flow_win_all_reachable_safe

/-- info: 'Nghttp2CodeCert.Proofs.m02_accept_client_stream_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m02_accept_client_stream_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.m02_two_accepted_client_streams_step_two' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.m02_two_accepted_client_streams_step_two

/-- info: 'Nghttp2CodeCert.Proofs.h03_step_cont_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h03_step_cont_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h03_cont_sys_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h03_cont_sys_inv_preserved

/-- info: 'Nghttp2CodeCert.Proofs.h03_cont_sys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h03_cont_sys_all_reachable_safe

/-- info: 'Nghttp2CodeCert.Proofs.h04_step_rst_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h04_step_rst_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h04_rst_sys_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h04_rst_sys_inv_preserved

/-- info: 'Nghttp2CodeCert.Proofs.h04_rst_sys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h04_rst_sys_all_reachable_safe

/-- info: 'Nghttp2CodeCert.Proofs.h06_eval_settings_clean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h06_eval_settings_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h06_oversized_settings_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h06_oversized_settings_rejected

/-- info: 'Nghttp2CodeCert.Proofs.h06_settings_align_mod_zero' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h06_settings_align_mod_zero

/-- info: 'Nghttp2CodeCert.Proofs.h01_eval_frame_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_eval_frame_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h01_eval_frame_clean_no_crash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_eval_frame_clean_no_crash

/-- info: 'Nghttp2CodeCert.Proofs.h01_post_term_rejects_and_stays_ign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_post_term_rejects_and_stays_ign

/-- info: 'Nghttp2CodeCert.Proofs.h01_term_sys_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_term_sys_inv_preserved

/-- info: 'Nghttp2CodeCert.Proofs.h01_term_sys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_term_sys_all_reachable_safe

/-- info: 'Nghttp2CodeCert.Proofs.h01_wire_len24_roundtrip' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h01_wire_len24_roundtrip

/-- info: 'Nghttp2CodeCert.Proofs.h02_eval_upgrade_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h02_eval_upgrade_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h02_upgrade_with_cl_or_te_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h02_upgrade_with_cl_or_te_rejected

/-- info: 'Nghttp2CodeCert.Proofs.h02_upgrade_with_header_clean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h02_upgrade_with_header_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h05_teardown_clean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h05_teardown_clean_sound

/-- info: 'Nghttp2CodeCert.Proofs.h05_stream_mem_sys_inv_preserved' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h05_stream_mem_sys_inv_preserved

/-- info: 'Nghttp2CodeCert.Proofs.h05_stream_mem_all_reachable_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms Nghttp2CodeCert.Proofs.h05_stream_mem_all_reachable_safe
