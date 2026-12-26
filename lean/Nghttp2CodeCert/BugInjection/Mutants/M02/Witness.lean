import Nghttp2CodeCert.Spec.FlowControlAndIds
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Mutants.M02

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 8
    bugId := "M02"
    category := Ng2BugCategory.mutant
    advisoryId := "MUTANT-NG2-M02"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_M02_STREAM_ID_MONOTONICITY" }

def lastSidWitness : Nat := 5
def benignNextSid : Nat := 7
def attackReplayedSid : Nat := 3

end Nghttp2CodeCert.BugInjection.Mutants.M02
