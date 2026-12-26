/-
  Nghttp2CodeCert — Tier-1 Security Specification (Normative Trusted Surface)
  Target: nghttp2/nghttp2 v1.72.0 (commit f3ba7e87e1c7fa901030199c88bb519ce8f56151)
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | Anti-Tautology Normative Predicates
-/

namespace Nghttp2CodeCert.Spec

/-- H01 (CVE-2026-27135 / GHSA-6933-cjhr-5qg6): Post-termination frame gate prevents FRAME_SIZE_ERROR assertion crash unconditionally. -/
def PostTermFrameSafe (terminated frameAccepted assertCrash : Bool)
    (frameLen maxFrameSize : Nat) : Prop :=
  assertCrash = false ∧
  (terminated = true → frameAccepted = false) ∧
  (frameAccepted = true → frameLen ≤ maxFrameSize)

/-- H02 (CVE-2026-58055): HTTP/1.1 Upgrade with Content-Length or Transfer-Encoding never forwards on keep-alive. -/
def UpgradeKeepAliveSafe (isUpgrade hasCl hasTe keepAlive fwdKeepAlive bodyDesync : Bool)
    (clVal : Nat) : Prop :=
  (isUpgrade = true → (hasTe = true ∨ hasCl = true ∨ clVal > 0) → fwdKeepAlive = false) ∧
  (keepAlive = false → fwdKeepAlive = false) ∧
  bodyDesync = false

/-- H03 (CVE-2024-28182 / GHSA-x6x3-gv8h-m57q): Bounded CONTINUATION count holds across reset/ignored header blocks. -/
def ContinuationBudgetSafe (contSeen maxCont contNext : Nat) (accepted : Bool) : Prop :=
  maxCont ≥ 1 → contSeen ≤ maxCont →
    contNext ≤ maxCont ∧ (contSeen = maxCont → accepted = false)

/-- H04 (CVE-2023-44487 / GHSA-vx74-f528-fxqg): Rapid Reset RST_STREAM burst budget bounds resets and triggers GOAWAY. -/
def RapidResetBudgetSafe (rstCnt rstBudget rstNext : Nat) (accepted goawaySent : Bool) : Prop :=
  rstBudget ≥ 1 → rstCnt ≤ rstBudget →
    rstNext ≤ rstBudget ∧ (rstCnt = rstBudget → accepted = false ∧ goawaySent = true)

/-- H05 (CVE-2023-35945 / GHSA-6pcr-v3hg-752p): Outbound frame teardown conserves stream & pending header-item allocations. -/
def StreamLeakConservation (created live freed pend liveNext freedNext pendNext : Nat) : Prop :=
  live ≥ 1 → live + freed = created → pend ≤ live →
    liveNext + 1 = live ∧ freedNext = freed + 1 ∧
    liveNext + freedNext = created ∧ pendNext ≤ liveNext ∧
    (live = 1 → liveNext = 0 ∧ pendNext = 0)

/-- H06 (CVE-2020-11080 / GHSA-q5wr-xfw9-q7xr): Accepted SETTINGS payload is 6-byte aligned and capped by max_settings. -/
def SettingsCapSafe (payloadBytes maxSettings nEntries : Nat) (accepted : Bool) : Prop :=
  accepted = true →
    payloadBytes % 6 = 0 ∧ nEntries * 6 = payloadBytes ∧
    nEntries ≤ maxSettings ∧ payloadBytes ≤ 6 * maxSettings

/-- M01 (RFC 9113 s6.9.1): Flow-control WINDOW_UPDATE enforces [0, 2^31 - 1] without signed 32-bit overflow. -/
def FlowWindowSafe (win inc winNext : Nat) (accepted : Bool) : Prop :=
  win ≤ 2147483647 →
    winNext ≤ 2147483647 ∧
    (accepted = true → inc ≥ 1 ∧ win + inc ≤ 2147483647 ∧ winNext = win + inc) ∧
    (accepted = false → winNext = win)

/-- M02 (RFC 9113 s5.1.1): Accepted client stream IDs are odd, positive, <= 2^31 - 1, and strictly monotonic. -/
def ClientStreamIdSafe (lastSid sid : Nat) (accepted : Bool) : Prop :=
  accepted = true → sid ≥ 1 ∧ sid ≤ 2147483647 ∧ sid % 2 = 1 ∧ lastSid < sid

end Nghttp2CodeCert.Spec
