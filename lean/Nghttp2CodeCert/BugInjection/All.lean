import Nghttp2CodeCert.BugInjection.Types
import Nghttp2CodeCert.BugInjection.Historical.H01.Witness
import Nghttp2CodeCert.BugInjection.Historical.H01.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H01.Disproof
import Nghttp2CodeCert.BugInjection.Historical.H02.Witness
import Nghttp2CodeCert.BugInjection.Historical.H02.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H02.Disproof
import Nghttp2CodeCert.BugInjection.Historical.H03.Witness
import Nghttp2CodeCert.BugInjection.Historical.H03.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H03.Disproof
import Nghttp2CodeCert.BugInjection.Historical.H04.Witness
import Nghttp2CodeCert.BugInjection.Historical.H04.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H04.Disproof
import Nghttp2CodeCert.BugInjection.Historical.H05.Witness
import Nghttp2CodeCert.BugInjection.Historical.H05.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H05.Disproof
import Nghttp2CodeCert.BugInjection.Historical.H06.Witness
import Nghttp2CodeCert.BugInjection.Historical.H06.NonVacuity
import Nghttp2CodeCert.BugInjection.Historical.H06.Disproof
import Nghttp2CodeCert.BugInjection.Mutants.M01.Witness
import Nghttp2CodeCert.BugInjection.Mutants.M01.NonVacuity
import Nghttp2CodeCert.BugInjection.Mutants.M01.Disproof
import Nghttp2CodeCert.BugInjection.Mutants.M02.Witness
import Nghttp2CodeCert.BugInjection.Mutants.M02.NonVacuity
import Nghttp2CodeCert.BugInjection.Mutants.M02.Disproof

namespace Nghttp2CodeCert.BugInjection

open Nghttp2CodeCert.Spec

def allBugCerts : List Ng2BugCert :=
  [ Historical.H01.cert, Historical.H02.cert, Historical.H03.cert,
    Historical.H04.cert, Historical.H05.cert, Historical.H06.cert,
    Mutants.M01.cert, Mutants.M02.cert ]

theorem all_eight_bugs_disproved :
    (let r := h01EvalFrameReverted true Historical.H01.attackMalformedPingLen Historical.H01.maxFrame true
     ¬ PostTermFrameSafe true r.frameAccepted r.assertCrash Historical.H01.attackMalformedPingLen Historical.H01.maxFrame) ∧
    (let r := h02EvalUpgradeReverted true true false true Historical.H02.attackCl
     ¬ UpgradeKeepAliveSafe true true false true r.fwdKeepAlive r.bodyDesync Historical.H02.attackCl) ∧
    (let r := h03StepContReverted Historical.H03.attackSeen Historical.H03.maxContWitness true
     ¬ ContinuationBudgetSafe Historical.H03.attackSeen Historical.H03.maxContWitness r.contNext r.accepted) ∧
    (let r := h04StepRstReverted Historical.H04.attackRstCnt Historical.H04.rstBudgetWitness
     ¬ RapidResetBudgetSafe Historical.H04.attackRstCnt Historical.H04.rstBudgetWitness r.rstNext r.accepted r.goawaySent) ∧
    (let r := h05TeardownReverted Historical.H05.attackLive Historical.H05.attackFreed Historical.H05.attackPend true
     ¬ StreamLeakConservation Historical.H05.attackCreated Historical.H05.attackLive Historical.H05.attackFreed Historical.H05.attackPend r.liveNext r.freedNext r.pendNext) ∧
    (let r := h06EvalSettingsReverted Historical.H06.attackPayloadBytes Historical.H06.maxSettingsWitness
     ¬ SettingsCapSafe Historical.H06.attackPayloadBytes Historical.H06.maxSettingsWitness r.nEntries r.accepted) ∧
    (let r := m01WindowUpdateReverted Mutants.M01.attackWin Mutants.M01.attackInc
     ¬ FlowWindowSafe Mutants.M01.attackWin Mutants.M01.attackInc r.winNext r.accepted) ∧
    (let r := m02AcceptClientStreamReverted Mutants.M02.lastSidWitness Mutants.M02.attackReplayedSid
     ¬ ClientStreamIdSafe Mutants.M02.lastSidWitness Mutants.M02.attackReplayedSid r.accepted) :=
  ⟨Historical.H01.buggy_not_safe,
   Historical.H02.buggy_not_safe,
   Historical.H03.buggy_not_safe,
   Historical.H04.buggy_not_safe,
   Historical.H05.buggy_not_safe,
   Historical.H06.buggy_not_safe,
   Mutants.M01.buggy_not_safe,
   Mutants.M02.buggy_not_safe⟩

end Nghttp2CodeCert.BugInjection
