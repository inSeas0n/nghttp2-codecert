import Nghttp2CodeCert.Spec.SessionTermination
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H01

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 1
    bugId := "H01"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2026-27135"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_H01_POST_TERM_ASSERT_CRASH" }

def maxFrame : Nat := NGHTTP2_MIN_MAX_FRAME_SIZE
def benignLen : Nat := 64
/-- Trailing PING frame with length=1 (!= 8): enters `NGHTTP2_IB_FRAME_SIZE_ERROR` (L6184->L6895->L6903 assert). -/
def attackMalformedPingLen : Nat := 1

def initState : TermSessionState :=
  { terminated := false
    iframeState := .readHead
    lastFrameLen := 0
    maxFrameSize := maxFrame
    lastAccepted := false
    assertCrash := false }

def stateAfterTermReverted : TermSessionState :=
  { initState with terminated := true, iframeState := .readHead, lastAccepted := false }

def stateAfterCrashReverted : TermSessionState :=
  { stateAfterTermReverted with
    iframeState := .frameSizeError
    lastFrameLen := attackMalformedPingLen
    lastAccepted := false
    assertCrash := true }

end Nghttp2CodeCert.BugInjection.Historical.H01
