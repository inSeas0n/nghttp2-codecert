import Nghttp2CodeCert.Spec.FlowControlAndIds
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Mutants.M01

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 7
    bugId := "M01"
    category := Ng2BugCategory.mutant
    advisoryId := "MUTANT-NG2-M01"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_M01_WINDOW_OVERFLOW_BYPASS" }

def benignWin : Nat := NGHTTP2_INITIAL_WINDOW_SIZE
def benignInc : Nat := 1024
def attackWin : Nat := NGHTTP2_MAX_WINDOW_SIZE
def attackInc : Nat := 1

end Nghttp2CodeCert.BugInjection.Mutants.M01
