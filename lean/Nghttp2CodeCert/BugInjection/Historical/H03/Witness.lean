import Nghttp2CodeCert.Spec.FrameDoSBudgets
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H03

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 3
    bugId := "H03"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2024-28182"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_H03_UNBOUNDED_CONTINUATIONS" }

def maxContWitness : Nat := 32
def benignSeen : Nat := 4
def attackSeen : Nat := 32

end Nghttp2CodeCert.BugInjection.Historical.H03
