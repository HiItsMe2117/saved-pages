# Calif Chain Analysis — Portability to iOS 26.6.1

Date: 2026-12-28
Source: CCC talk by Anna (Calif) — ShadyVertex + AVE2 negative-width + IOSurface carrier

## TL;DR

Anna's talk describes a **complete exploit chain** on iOS 27.0.1:
1. PDF renderer OOB read/write (ShadyVertex) → code exec in renderer process
2. Sandbox escape via CoreGraphics re-use across processes → VideoCodecD
3. AVE2 SPS encoder negative-width bit-seeker → kernel pointer leaks + writes
4. IOSurface corruption → Unix socket mbuf carrier → stable kernel R/W

**All three bugs appear to be live on 26.6.1.** The PDF OOB write was fixed in
27.1, the OOB read in 27.3. The AVE2 negative-width was fixed in 27.2.1/27.3.
None of these fixes exist in 26.6.1 (build 23G83).

---

## Bug 1: ShadyVertex (PDF Type-5 Shading OOB)

### The Vulnerability

PDF type-5 (lattice-form) shading defines mesh vertices with position + a
parameter T that gets mapped to a color via a PostScript type-4 function.

The vertex struct has space for **5 color channels max**. But the function's
output range (`C0`/`range`) sets how many channels the function actually writes,
and the input domain sets how many it reads. Other shading types clamp these.
**Type 5 does not.**

- **OOB Write**: `C0` defines 8+ output channels → function writes past the
  5-channel vertex buffer → linear stack overflow
- **OOB Read**: `domain` defines extra inputs → function reads past allocated
  input → leaks adjacent stack/heap data (pointers)

### Primitives Gained

The PostScript type-4 function evaluator provides:
- `index` — copy stack element (normally: copy color; exploited: copy pointer)
- `add`/`sub` — arithmetic (normally: on colors; exploited: on pointers)
- Linear stack write at function return (normally: store color; exploited: write pointer)
- Logic, branches, stack ops — full weird machine

**From a single PDF file:**
1. OOB read → leak dyld shared cache pointer (ASLR bypass)
2. OOB read → leak stack address
3. Build fake CG context object in PostScript
4. Linear stack write → overwrite CG context reference
5. Callback-oriented programming chain → Lua interpreter
6. **Arbitrary code execution** (still in sandbox)

### 26.6.1 Status

| Component | Fixed in | Present on 26.6.1? |
|---|---|---|
| OOB write (C0/range) | 27.1 | **YES** |
| OOB read (domain) | 27.3 | **YES** |
| PostScript evaluator | Not a bug | Present |

**Both halves are live.** This gives us a full read/write primitive from any
process that renders PDFs.

### Attack Surface

CoreGraphics PDF rendering is available from:
- QuickLook UI extension (iMessage, Mail, Files)
- Safari
- SpringBoard
- Any app using CGPDFDocument / UIGraphics
- **ResearchHost** (if it can render PDFs via CoreGraphics)

---

## Bug 2: AVE2 Negative-Width Bit-Seeker

### THIS IS A DIFFERENT BUG FROM CVE-2026-112689

Our existing CVE-2026-112689 is a TOCTOU OOB write in the AVE2 driver.
This new bug is in the **SPS (Sequence Parameter Set) encoder** — specifically
the `log2_max_pic_order_count` field.

### The Vulnerability

H.265/HEVC spec says `log2_max_pic_order_count` must be 0–12 inclusive.
The Apple EVE (video encoder) code:
1. `client_check_info()` validates many fields but **never checks this one**
2. Raw fields copied via `memmove` — fully attacker-controlled
3. During encoding, this value is used to compute bit width:
   ```
   raw_width = log2_max_pic_order_count  // attacker-controlled
   width = (int32_t)(raw_width + offset) // if raw MSB set → negative
   write_bits(buffer, value, width)      // negative width!
   ```
4. If width == 0: write is skipped (nop)
5. If width < 0: **cursor goes backwards** (the write position decrements)
6. Check ensures cursor doesn't go past END of buffer, but NOT before START

### Exploitation

1. Encode a valid VPS (Video Parameter Set) first
2. Encode SPS with crafted `log2_max_pic_order_count` → cursor goes backwards
3. Overwrite `ps_context_count` from 1 to 513
4. Now iterating PS records goes past the allocated 21 → reads attacker-
   controlled fake records placed in raw VPS data

**Pointer leaks via fake PS records:**
- Owning task pointer
- PCFG pointer within AVE HW BSS section → **KASLR slide**
- Sub-referencing pointer
- IOSurface / FPS pointers (used for overlap attack)

**Write primitive via FPS/surface swap:**
- Override FPS pointer → point at EVE surface struct
- Timestamp buffer overlaps with surface name field
- 16-byte partially-controlled write (signed 64s and 32s)
- Non-negative check prevents direct kernel pointer writes → need overlapping writes

### 26.6.1 Status

| Component | Fixed in | Present on 26.6.1? |
|---|---|---|
| Missing range check on log2_max_pic_order_count | 27.3 | **YES** |
| Backward bit-seeker (no underflow check) | 27.3 | **YES** |
| PS record OOB iteration | 27.2.1 | **YES** |
| FPS/surface pointer swap leak | 27.2.1 | **YES** |

**All components are live on 26.6.1.**

### Critical: Sandbox Bypass for AVE2 Access

Our GROUND_TRUTH shows AppleAVE2Driver returns `kIOReturnNotPermitted` from
ResearchHost due to sandbox restrictions. But this talk reveals a different
access path:

```
App/ResearchHost
  → VideoToolbox framework (public API)
    → VideoCodecD daemon (has AVE2 entitlements)
      → AppleAVE2Driver IOKit
```

The speaker notes: "most code in iOS unless it's very heavily sandboxed" —
encoding goes to VideoCodecD. The question is whether ResearchHost's
VideoToolbox calls go in-process (blocked) or to VideoCodecD (permitted).

**This needs empirical verification on-device.**

---

## Bug 3: IOSurface + Socket Carrier (Post-Exploitation)

After gaining kernel pointer leaks and limited writes through AVE2:

1. Corrupt IOSurface `data` property via overlapping byte writes
2. Pin leaked IOSurface to Mac board (survives EV2 teardown)
3. Create Unix socket, point kernel-owned receive queue at synthetic mbuf
   header on a locked app page
4. Reads via `recv(MSG_PEEK)`, writes via `send` — same carrier as Terminus
5. Restore EVE FPS pointer for clean user client teardown

This is the same carrier pattern documented in Terminus's `transport.m`.

---

## Full Chain on 26.6.1

### Path A: PDF → AVE2 (matches talk exactly)

```
1. Craft PDF with ShadyVertex type-5 shading exploit
2. Trigger render in target process → code exec (sandbox)
3. Hop to VideoCodecD via CoreGraphics re-use or XPC
4. From VideoCodecD: trigger AVE2 negative-width exploit
5. Leak KASLR slide + kernel pointers
6. IOSurface corruption → socket carrier → kernel R/W
```

### Path B: ResearchHost Direct (simpler, needs verification)

```
1. From ResearchHost: call VideoToolbox to encode H.265
2. If encoding goes to VideoCodecD: trigger negative-width bug
3. Leak KASLR + pointers from ps_context data (readable from userspace)
4. IOSurface overlap writes → socket carrier → kernel R/W
```

Path B is simpler but depends on whether ResearchHost's VideoToolbox
calls reach VideoCodecD or stay in-process (and thus sandbox-blocked).

### Path C: Terminus KASLR + This Chain's Writes

```
1. Terminus decmpfs LZFSE leak → KASLR slide (no AVE2 needed)
2. ShadyVertex PDF → code exec in any PDF renderer
3. Use known KASLR slide to build precise kernel write gadgets
4. IOSurface corruption → socket carrier → kernel R/W
```

---

## Immediate Next Steps

### Priority 1: VideoToolbox → VideoCodecD routing (empirical)

Does ResearchHost's VTCompressionSession go to VideoCodecD or stay in-process?

```python
# Probe: attempt H.265 encode, check if VideoCodecD is involved
# If VTCompressionSessionCreate succeeds and encoding works,
# the daemon path is active
import subprocess
# Check if VideoCodecD is running after a VideoToolbox encode attempt
```

### Priority 2: ShadyVertex PDF POC

Build a minimal PDF with type-5 shading, C0 defining 8 channels, domain
extending read range. Render it via CoreGraphics in ResearchHost.

### Priority 3: Terminus KASLR probe

(Already planned — see TERMINUS_KASLR_ANALYSIS.md Phase 1)

---

## MTE Notes from Talk

- MTE constrains weird machine states → smaller search space
- Models (LLMs) perform BETTER with MTE on — reduced states make exhaustive
  search more tractable
- Exon malloc / calloc type already constrain classical heap corruption even
  without MTE
- MTE bypass strategies: borrowed tags (intra-struct overflow), canonically
  tagged targets (stack = tag 0), tag leaks (info leaks, timing side channels)
- iPhone 16 Plus (A18) does NOT have MTE in production — only iPhone 18 Pro+

**A18 (our target) does not have MTE.** We only need to deal with exon malloc /
calloc type isolation, not MTE tags.

---

## Files

- This analysis: `CALIF_CHAIN_ANALYSIS.md`
- Terminus KASLR: `TERMINUS_KASLR_ANALYSIS.md`
- Ground truth: `GROUND_TRUTH.md`
