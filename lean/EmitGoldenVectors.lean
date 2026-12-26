/-
  Nghttp2CodeCert — Deterministic 160-Vector Golden Emitter (20 per case x 8 cases = 80 accept + 80 reject)
  Reuses ConstellationCore.WireJson JSON serializers; supports `--stdout` for CI diff verification.
-/
import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open ConstellationCore.WireJson

private def fmtField (k v : String) : String :=
  jStr k ++ ": " ++ v

private def fmtObj (fields : List String) : String :=
  "{" ++ String.intercalate ", " fields ++ "}"

-- H01: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, terminated, frameLen, maxFrameSize, malformedPing)
private def h01Cases : List (String × Bool × Nat × Nat × Bool) :=
  [ ("H01-A01", false, 0, 16384, false)
  , ("H01-A02", false, 4, 16384, false)
  , ("H01-A03", false, 8, 16384, false)
  , ("H01-A04", false, 16, 16384, false)
  , ("H01-A05", false, 64, 16384, false)
  , ("H01-A06", false, 256, 16384, false)
  , ("H01-A07", false, 1024, 16384, false)
  , ("H01-A08", false, 4096, 16384, false)
  , ("H01-A09", false, 16384, 16384, false)
  , ("H01-A10", false, 20000, 24576, false)
  , ("H01-R01", true, 1, 16384, true)
  , ("H01-R02", true, 0, 16384, true)
  , ("H01-R03", true, 7, 16384, true)
  , ("H01-R04", true, 9, 16384, true)
  , ("H01-R05", true, 16, 16384, true)
  , ("H01-R06", true, 16385, 16384, false)
  , ("H01-R07", true, 8, 16384, false)
  , ("H01-R08", true, 64, 16384, false)
  , ("H01-R09", false, 1, 16384, true)
  , ("H01-R10", false, 16385, 16384, false)
  ]

private def emitH01 (row : String × Bool × Nat × Nat × Bool) : String :=
  let (vid, term, flen, mfs, mping) := row
  let r := h01EvalFrameClean term flen mfs mping
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H01")
    , fmtField "advisory_id" (jStr "CVE-2026-27135")
    , fmtField "terminated" (jBool term)
    , fmtField "frame_len" (jNat flen)
    , fmtField "max_frame_size" (jNat mfs)
    , fmtField "malformed_ping" (jBool mping)
    , fmtField "expected_ok" (jBool r.frameAccepted)
    , fmtField "expected_crash" (jBool r.assertCrash)
    ]

-- H02: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, isUpgrade, hasCl, hasTe, keepAlive, clVal)
private def h02Cases : List (String × Bool × Bool × Bool × Bool × Nat) :=
  [ ("H02-A01", false, false, false, true, 0)
  , ("H02-A02", false, false, false, false, 0)
  , ("H02-A03", false, true, false, true, 0)
  , ("H02-A04", false, true, false, true, 16)
  , ("H02-A05", false, true, false, true, 64)
  , ("H02-A06", false, true, false, false, 128)
  , ("H02-A07", false, true, false, true, 256)
  , ("H02-A08", false, false, true, true, 0)
  , ("H02-A09", true, false, false, false, 0)
  , ("H02-A10", true, false, false, true, 0)
  , ("H02-R01", true, true, false, true, 64)
  , ("H02-R02", true, true, false, true, 1)
  , ("H02-R03", true, true, false, true, 8)
  , ("H02-R04", true, true, false, true, 32)
  , ("H02-R05", true, true, false, true, 256)
  , ("H02-R06", true, true, false, true, 1024)
  , ("H02-R07", true, true, false, false, 0)
  , ("H02-R08", true, true, false, false, 64)
  , ("H02-R09", true, false, true, true, 0)
  , ("H02-R10", true, false, true, false, 0)
  ]

private def emitH02 (row : String × Bool × Bool × Bool × Bool × Nat) : String :=
  let (vid, isUpg, hasCl, hasTe, ka, clVal) := row
  let r := h02EvalUpgradeClean isUpg hasCl hasTe ka clVal
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H02")
    , fmtField "advisory_id" (jStr "CVE-2026-58055")
    , fmtField "is_upgrade" (jBool isUpg)
    , fmtField "has_cl" (jBool hasCl)
    , fmtField "has_te" (jBool hasTe)
    , fmtField "keep_alive" (jBool ka)
    , fmtField "cl_val" (jNat clVal)
    , fmtField "expected_ok" (jBool (!r.rejected))
    , fmtField "expected_fwd_ka" (jBool r.fwdKeepAlive)
    , fmtField "expected_desync" (jBool r.bodyDesync)
    ]

-- H03: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, contSeen, maxCont, streamReset)
private def h03Cases : List (String × Nat × Nat × Bool) :=
  [ ("H03-A01", 0, 1, false)
  , ("H03-A02", 0, 8, false)
  , ("H03-A03", 1, 8, false)
  , ("H03-A04", 3, 8, false)
  , ("H03-A05", 7, 8, false)
  , ("H03-A06", 0, 4, true)
  , ("H03-A07", 2, 4, true)
  , ("H03-A08", 3, 4, true)
  , ("H03-A09", 7, 16, true)
  , ("H03-A10", 15, 16, false)
  , ("H03-R01", 1, 1, false)
  , ("H03-R02", 2, 2, false)
  , ("H03-R03", 4, 4, false)
  , ("H03-R04", 8, 8, false)
  , ("H03-R05", 10, 8, false)
  , ("H03-R06", 1, 1, true)
  , ("H03-R07", 4, 4, true)
  , ("H03-R08", 8, 8, true)
  , ("H03-R09", 16, 16, true)
  , ("H03-R10", 32, 32, true)
  ]

private def emitH03 (row : String × Nat × Nat × Bool) : String :=
  let (vid, seen, maxC, srst) := row
  let r := h03StepContClean seen maxC srst
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H03")
    , fmtField "advisory_id" (jStr "CVE-2024-28182")
    , fmtField "cont_seen" (jNat seen)
    , fmtField "max_cont" (jNat maxC)
    , fmtField "stream_reset" (jBool srst)
    , fmtField "expected_ok" (jBool r.accepted)
    , fmtField "expected_err_too_many" (jBool r.errTooMany)
    ]

-- H04: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, rstCnt, rstBudget)
private def h04Cases : List (String × Nat × Nat) :=
  [ ("H04-A01", 0, 1)
  , ("H04-A02", 0, 2)
  , ("H04-A03", 1, 2)
  , ("H04-A04", 0, 5)
  , ("H04-A05", 4, 5)
  , ("H04-A06", 3, 8)
  , ("H04-A07", 7, 8)
  , ("H04-A08", 9, 10)
  , ("H04-A09", 15, 16)
  , ("H04-A10", 31, 32)
  , ("H04-R01", 1, 1)
  , ("H04-R02", 2, 2)
  , ("H04-R03", 3, 2)
  , ("H04-R04", 4, 4)
  , ("H04-R05", 5, 5)
  , ("H04-R06", 8, 8)
  , ("H04-R07", 10, 10)
  , ("H04-R08", 16, 16)
  , ("H04-R09", 32, 32)
  , ("H04-R10", 1000, 1000)
  ]

private def emitH04 (row : String × Nat × Nat) : String :=
  let (vid, cnt, budget) := row
  let r := h04StepRstClean cnt budget
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H04")
    , fmtField "advisory_id" (jStr "CVE-2023-44487")
    , fmtField "rst_cnt" (jNat cnt)
    , fmtField "rst_budget" (jNat budget)
    , fmtField "expected_ok" (jBool r.accepted)
    , fmtField "expected_goaway" (jBool r.goawaySent)
    ]

-- H05: 20 vectors (10 accept + 10 reject, derived directly from Tier-2 h05SessionSendClean)
-- Tuple: (id, goawayRecv, nStreams, closeCbFatal)
private def h05Cases : List (String × Bool × Nat × Bool) :=
  [ ("H05-A01", false, 1, false)
  , ("H05-A02", false, 2, false)
  , ("H05-A03", false, 3, false)
  , ("H05-A04", false, 4, false)
  , ("H05-A05", false, 5, false)
  , ("H05-A06", false, 1, true)
  , ("H05-A07", false, 2, true)
  , ("H05-A08", false, 3, true)
  , ("H05-A09", false, 4, true)
  , ("H05-A10", false, 5, true)
  , ("H05-R01", true, 1, true)
  , ("H05-R02", true, 2, true)
  , ("H05-R03", true, 3, true)
  , ("H05-R04", true, 4, true)
  , ("H05-R05", true, 5, true)
  , ("H05-R06", true, 1, false)
  , ("H05-R07", true, 2, false)
  , ("H05-R08", true, 3, false)
  , ("H05-R09", true, 4, false)
  , ("H05-R10", true, 5, false)
  ]

private def emitH05 (row : String × Bool × Nat × Bool) : String :=
  let (vid, goawayRecv, nStreams, closeCbFatal) := row
  let r := h05SessionSendClean goawayRecv nStreams closeCbFatal
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H05")
    , fmtField "advisory_id" (jStr "CVE-2023-35945")
    , fmtField "goaway_received" (jBool goawayRecv)
    , fmtField "n_streams" (jNat nStreams)
    , fmtField "close_cb_fatal" (jBool closeCbFatal)
    , fmtField "expected_ok" (jBool r.sendOk)
    , fmtField "expected_zero_leak" (jBool r.zeroLeak)
    ]

-- H06: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, payloadBytes, maxSettings)
private def h06Cases : List (String × Nat × Nat) :=
  [ ("H06-A01", 0, 32)
  , ("H06-A02", 6, 1)
  , ("H06-A03", 6, 32)
  , ("H06-A04", 12, 32)
  , ("H06-A05", 18, 32)
  , ("H06-A06", 24, 32)
  , ("H06-A07", 48, 8)
  , ("H06-A08", 96, 16)
  , ("H06-A09", 192, 32)
  , ("H06-A10", 384, 64)
  , ("H06-R01", 12, 1)
  , ("H06-R02", 54, 8)
  , ("H06-R03", 102, 16)
  , ("H06-R04", 198, 32)
  , ("H06-R05", 384, 32)
  , ("H06-R06", 768, 32)
  , ("H06-R07", 12288, 32)
  , ("H06-R08", 1, 32)
  , ("H06-R09", 5, 32)
  , ("H06-R10", 7, 32)
  ]

private def emitH06 (row : String × Nat × Nat) : String :=
  let (vid, pbytes, maxS) := row
  let r := h06EvalSettingsClean pbytes maxS
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "H06")
    , fmtField "advisory_id" (jStr "CVE-2020-11080")
    , fmtField "payload_bytes" (jNat pbytes)
    , fmtField "max_settings" (jNat maxS)
    , fmtField "expected_ok" (jBool r.accepted)
    , fmtField "expected_enhance_your_calm" (jBool r.enhanceYourCalm)
    ]

-- M01: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, initWin >= 65535, inc)
private def m01Cases : List (String × Nat × Nat) :=
  [ ("M01-A01", 65535, 1)
  , ("M01-A02", 65535, 1024)
  , ("M01-A03", 65535, 65535)
  , ("M01-A04", 65535, 1048576)
  , ("M01-A05", 100000, 50000)
  , ("M01-A06", 1048576, 1048576)
  , ("M01-A07", 1000000000, 1000000000)
  , ("M01-A08", 2147483646, 1)
  , ("M01-A09", 2147418112, 65535)
  , ("M01-A10", 65535, 2147418112)
  , ("M01-R01", 65535, 0)
  , ("M01-R02", 100000, 0)
  , ("M01-R03", 2147483647, 1)
  , ("M01-R04", 2147483647, 65535)
  , ("M01-R05", 2147483646, 2)
  , ("M01-R06", 2147418113, 65535)
  , ("M01-R07", 65535, 2147418113)
  , ("M01-R08", 65535, 2147483647)
  , ("M01-R09", 1073741824, 1073741824)
  , ("M01-R10", 2000000000, 200000000)
  ]

private def emitM01 (row : String × Nat × Nat) : String :=
  let (vid, win, inc) := row
  let r := m01WindowUpdateClean win inc
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "M01")
    , fmtField "advisory_id" (jStr "MUTANT-NG2-M01")
    , fmtField "win" (jNat win)
    , fmtField "inc" (jNat inc)
    , fmtField "expected_ok" (jBool r.accepted)
    , fmtField "expected_win_next" (jNat r.winNext)
    ]

-- M02: 20 vectors (10 accept + 10 reject)
-- Tuple: (id, lastSid, sid)
private def m02Cases : List (String × Nat × Nat) :=
  [ ("M02-A01", 0, 1)
  , ("M02-A02", 0, 3)
  , ("M02-A03", 1, 3)
  , ("M02-A04", 1, 5)
  , ("M02-A05", 3, 5)
  , ("M02-A06", 5, 7)
  , ("M02-A07", 5, 9)
  , ("M02-A08", 7, 11)
  , ("M02-A09", 101, 103)
  , ("M02-A10", 1001, 2147483647)
  , ("M02-R01", 0, 0)
  , ("M02-R02", 0, 2)
  , ("M02-R03", 1, 2)
  , ("M02-R04", 3, 4)
  , ("M02-R05", 5, 8)
  , ("M02-R06", 1, 1)
  , ("M02-R07", 5, 5)
  , ("M02-R08", 5, 3)
  , ("M02-R09", 9, 1)
  , ("M02-R10", 101, 99)
  ]

private def emitM02 (row : String × Nat × Nat) : String :=
  let (vid, lastSid, sid) := row
  let r := m02AcceptClientStreamClean lastSid sid
  fmtObj
    [ fmtField "id" (jStr vid)
    , fmtField "case_id" (jStr "M02")
    , fmtField "advisory_id" (jStr "MUTANT-NG2-M02")
    , fmtField "last_sid" (jNat lastSid)
    , fmtField "sid" (jNat sid)
    , fmtField "expected_ok" (jBool r.accepted)
    , fmtField "expected_last_sid_next" (jNat r.lastSidNext)
    ]

private def allRenderedVectors : List String :=
  h01Cases.map emitH01 ++
  h02Cases.map emitH02 ++
  h03Cases.map emitH03 ++
  h04Cases.map emitH04 ++
  h05Cases.map emitH05 ++
  h06Cases.map emitH06 ++
  m01Cases.map emitM01 ++
  m02Cases.map emitM02

def renderGoldenJson : String :=
  let header :=
    "{\n" ++
    "  \"schema_version\": \"nghttp2-golden-vectors-v1\",\n" ++
    "  \"upstream_repo\": \"https://github.com/nghttp2/nghttp2\",\n" ++
    "  \"upstream_tag\": \"v1.72.0\",\n" ++
    "  \"upstream_commit\": \"f3ba7e87e1c7fa901030199c88bb519ce8f56151\",\n" ++
    "  \"total_vectors\": " ++ toString allRenderedVectors.length ++ ",\n" ++
    "  \"accept_vectors\": 80,\n" ++
    "  \"reject_vectors\": 80,\n" ++
    "  \"cases_covered\": [\"H01\", \"H02\", \"H03\", \"H04\", \"H05\", \"H06\", \"M01\", \"M02\"],\n" ++
    "  \"vectors\": [\n    " ++
    String.intercalate ",\n    " allRenderedVectors ++
    "\n  ]\n}\n"
  header

def main (args : List String) : IO Unit := do
  let payload := renderGoldenJson
  match args with
  | ["--stdout"] => IO.print payload
  | [] => IO.print payload
  | ["--out", outPath] => IO.FS.writeFile outPath payload
  | _ => IO.print payload
