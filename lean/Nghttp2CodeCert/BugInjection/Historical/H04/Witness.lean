import Nghttp2CodeCert.Spec.FrameDoSBudgets
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H04

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 4
    bugId := "H04"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2023-44487"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_H04_RAPID_RESET_BYPASS" }

def rstBudgetWitness : Nat := NGHTTP2_DEFAULT_STREAM_RESET_BURST
def benignRstCnt : Nat := 10
def attackRstCnt : Nat := 1000

end Nghttp2CodeCert.BugInjection.Historical.H04
