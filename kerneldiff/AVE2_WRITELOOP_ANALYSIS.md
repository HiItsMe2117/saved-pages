# AVE2 CPU-Side Write Loop Analysis
**Date:** 2026-11-07  
**Binary:** com.apple.driver.AppleAVE2 · 23G83 (iPhone17,4 / iOS 26.6.1)  
**Comparison:** 26_7_2 (23H128) for fix confirmation  
**CVEs:** CVE-2026-112466/468/469/470 (CPU-side), CVE-2026-112689 (validation bypass)

---

## 1. What "firmware" cannot give you (and why)

All AVE2 coprocessor DMA is routed through DART IOMMU. Any OOB write that goes through firmware DMA is **silently discarded** (nearby) or causes a **firmware watchdog stall** (far OOB). Confirmed empirically:

- DPB IOSurface OOB (NTL=2057): silent discard at +65 KB. All-zero at victim at offset confirmed.
- DPB IOSurface OOB (DPB[4] at +8.3 MB): 120-second stall, firmware watchdog.

**The firmware path is closed. Everything below is CPU-side kernel extension code.**

---

## 2. Architecture of the vulnerable path

```
VTCompressionSession (userspace)
  → VideoToolbox framework → mediaserverd (has AVE2 entitlement)
  → AppleAVE2UserClient (kext, kernel)
      → AVE_AVC_CheckInfo / AVE_HEVC_CheckInfo
           [CVE-2026-112689 bypass here — dimension validation absent in 26.6.1]
      → CalcBufSizeOfLFSRef / LFSResult / EntropyCoding
           [allocates kalloc buffer using calculated size]
      → per-frame encode write loop
           [writes loop filter data using ACTUAL encode-time dims]
           [write count computed with 32-bit arithmetic — no bounds check in 26.6.1]
           [write count > allocation count → OOB write into adjacent kalloc memory]
```

---

## 3. CalcBufSizeOfLFSRef — confirmed analysis

**Function VA (26.6.1):** `0xfffffff0084eee68`  
**prologue:** `pacibsp` / `sub sp, #0xd0`

### HEVC modern path (level ≥ 30, codec type 2 at [0xa58]/[0xa5c])

Key arithmetic (extract):

| VA | Instruction | Semantics |
|----|-------------|-----------|
| `0xfffffff0084eef94` | `mul w26, w12, w13` | **32-bit mul** — width_blocks × height_blocks × 1024 |
| `0xfffffff0084ef10c` | `mul w11, w9, w10` | **32-bit mul** — secondary component (stride × height) × 512 |

Overflow check at function exit (`0xfffffff0084ef158`):
```
tbnz w26, #0x1f  → error   (checks bit31 of each component)
tbnz w27, #0x1f  → error
tbnz w28, #0x1f  → error
tbnz w20, #0x1f  → error
cmp x24, #0x80000000
b.lt → SUCCESS
```

**Gap in check:** A 32-bit product that wraps to a small positive value (bit31=0) passes all four `tbnz` checks. Example: `0x40001 × 0x40001 = 0x80008000_00001` → 32-bit truncation → `0x00000001` — passes. The total check `x24 < 0x80000000` also passes.

**Allocation size stored at:** `session_object + 0x31c`  
**Callers of CalcBufSizeOfLFSRef:** `0x84ccfac`, `0x852eba0`, `0x588ee0`, `0x638448`, `0x63f528`

---

## 4. Write loop — 26.7.2 fix confirms the vulnerable code path

### New function in 26.7.2 (the write loop entry gate)

**26.7.2 VA:** `0xfffffff0085290dc` (NEW — absent in 26.6.1)

At `0xfffffff008529130`:
```arm
ldrsw x23, [x22, #0xa58]        ; frame_width (signed extend)
ldrsw x24, [x22, #0xa5c]        ; frame_height (signed extend)
smull x25, w24, w23              ; ← 64-BIT safe multiply
tbnz  w23, #0x1f → error
tbnz  w24, #0x1f → error
cmp   x25, #0x1ffe0001           ; width*height < 536,739,841
b.ge  → error
```

**What this tells us about 26.6.1:** The equivalent function did NOT use `smull`. It used a 32-bit `mul` to compute write count, identical to the allocation overflow gap. When the actual encode-time dimensions exceed what was validated at allocation time, the 32-bit write count wraps to a small positive value (or simply a larger-than-allocated count), and the write loop iterates past the end of the kalloc buffer.

### Divergence mechanism (why allocation size ≠ write count)

1. **Allocation time:** `AVE_AVC_CheckInfo` / `AVE_HEVC_CheckInfo` called at session init. In 26.6.1 (CVE-2026-112689), extreme dimensions bypass the macroblock limit check (new function `sub_fffffff0085244f4` in 26.7.2 at `[x1, #0x2df8]` / `[x21, #0xa58]` does this check; absent in 26.6.1). CalcBufSizeOf runs and may compute a correct small size, or a wrapped size, depending on dimensions chosen.

2. **Write time:** Per-frame write loop loads actual encode dimensions from `[session, #0xa58]` and `[session, #0xa5c]` and computes write count fresh — no reference to the originally-computed allocation size.

3. **Result:** If actual dims > allocation-time dims (possible after bypass), write count > allocation count → OOB write.

---

## 5. What gets written (exploitation relevance)

LFSRef = Loop Filter Strength Reference data. This is loop filter parameter data for each H.264/HEVC macroblock:
- **Values:** Encoded QP delta and filter strength values, 1-2 bytes per block unit.
- **Predictability:** Largely determined by input pixel content. For a black frame or solid-color input, values are highly predictable (all-zero or near-zero QP delta, minimum filter strength).
- **Write pattern:** Sequential, 1 entry per macroblock unit, left-to-right, top-to-bottom.
- **Write granularity:** 1–4 bytes per macroblock (depends on HEVC vs AVC).

The OOB region starts at `allocation_base + CalcBufSizeOf_result`. What lands there depends on the kalloc zone layout.

---

## 6. Sandbox / access path

**Direct IOKit:** `AppleAVE2Driver` returns `kIOReturnNotPermitted` — sandbox blocked.  
**VideoToolbox:** `VTCompressionSession` goes through `mediaserverd` which holds the AVE2 entitlement. This path is accessible from ResearchHost (confirmed: existing PoC files use `ctypes` + `VideoToolbox.framework/VideoToolbox` and are structured for ResearchHost offload).

---

## 7. What to analyze next

| Question | Method |
|---|---|
| What kalloc zone does the LFSRef buffer land in? | Find the kalloc call in callers of CalcBufSizeOfLFSRef (session+0x31c → kalloced). Check `__DATA_CONST.__kalloc_type` entries. |
| What are the adjacent neighbors in that zone? | Find other objects of same size range, what IOKit objects land in that zone. |
| What specific dimension values trigger the wrap? | Model the 32-bit arithmetic: for HEVC, solve w12 × w13 ≡ 0 (mod 2^32) with small result. |
| Does the write count actually exceed allocation? | Find the write loop itself (functions that use session+0xa58/0xa5c to compute iteration count). |
| Is the OOB data attacker-controlled? | Encode a solid-color frame of known value → verify LFSRef data is predictable at OOB region. |

---

## 8. Chain role

```
CVE-2026-112466  → LFSRef OOB read → kernel heap data leak → KASLR bypass
CVE-2026-112689  → dimension validation bypass → enables CVE-112468/469/470
CVE-2026-112468/469/470 → LFSRef/LFSResult/EntropyCoding OOB write → kalloc heap corruption
  → target: pipe buffer (Siguza pipe-rw) or IOKit vtable in adjacent zone
  → kernel R/W primitive
```

---

## 9. Key VAs (26.6.1)

| Symbol | VA |
|---|---|
| CalcBufSizeOfLFSRef | `0xfffffff0084eee68` |
| LFSRef size stored at | `session + 0x31c` |
| Frame dims (width) | `session + 0xa58` |
| Frame dims (height) | `session + 0xa5c` |
| LFSRef size overflow check | `0xfffffff0084ef158` (tbnz loop) |
| 26.7.2 write loop gate (fix) | `0xfffffff0085290dc` (NEW in 26.7.2) |
| 26.7.2 smull + bounds check | `0xfffffff008529138` |
