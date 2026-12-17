# EverWatch Brand Identity & Graphics Standards

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="logo-light.svg" />
  <img src="logo-light.svg" width="431" alt="EverWatch" />
</picture>

</div>

---

## 1. Brand Essence & Quartet Architecture

**EverWatch** is the autonomous active cyber-defense and self-healing watcher layer of the Evernode multichain architecture, completing a unified four-protocol Swiss-Modernist identity system alongside [Everlink](https://github.com/XRPLNick/everlink), [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), and [SuperDex](https://github.com/XRPLNick/superdex).

| Protocol | Role | Geometric Signature | Primary Accent |
|---|---|---|---|
| **Everlink** | Autonomous ILP/STREAM payment routing | Horizontal interlocking `45°` stadium chain-links (`C2`) | Signal Crimson (`#E11D48` / `#F43F5E`) |
| **Sovereign Mesh** | Programmable 12-chain BFT validator runtime | Five interlocking pentagonal vault blades (`C5`) | Ice Cobalt (`#0284C7` / `#38BDF8`) |
| **SuperDex** | Autonomous 9-chain native BFT DEX | Vertical interlocking `45°` Atomic `S`-Nexus (`C2`) | Sovereign Emerald (`#059669` / `#10B981`) |
| **EverWatch** | Autonomous BFT active defense & 4-gate self-healing | Horizontal interlocking `45°` **Sentinel Oculus** (`C2`) | **Sentinel Amber** (`#D97706` / `#F59E0B`) |

Together, the four identities form an intentional **Crimson · Cobalt · Emerald · Amber** Swiss industrial signal quartet anchored on shared Obsidian (`#0B0F19`) and Porcelain (`#F8FAFC`) neutrals and a unified `112 px` lockup grid.

---

## 2. The Sentinel Oculus Trademark (`mark.svg`)

Informed by Swiss-Modernist geometric reduction (*Paul Rand*, *Jens Müller — LOGO Modernism*, *David Airey — Logo Design Love*, and *Josef Müller-Brockmann — Grid Systems*), the symbol avoids literal security clichés (cartoon shields, padlocks, or anatomical eyes) in favor of pure mathematical dual-Gestalt geometry.

It is constructed on a `45°`-rotated orthogonal grid `(u, v)` centered at `(64, 64)` within a `128 × 128` master canvas using **strictly two** congruent, `180°`-rotationally symmetric (`C2`) planar paths:

- **Macro Gestalt (Sentinel Oculus / Radar Aperture)**: Sweeping upper and lower lens arcs (`R_brow = 29.00`) compress the `45°` perimeter into an unmistakable horizontal optical aperture (`102.76 × 91.66 px`) that reads immediately at any viewing distance.
- **Interior Interlock & Negative Space (`W` / Iris Containment)**: Two opposing `45°` sentinel blades fold inward past the center `(64, 64)` across a harmonized `6.00 px` negative-space channel — simultaneously expressing an active radar pulse / architectural **`W`**, non-unilateral consensus interlock, and real-time containment around a protected core.
- **Exact Construction Parameters**:
  - Uniform ribbon stroke weight: `W = 12.80` (`h = 6.40`)
  - Uniform parallel channel gap: `G = 6.00` (maintaining `2.13 : 1` solid-to-channel clarity)
  - Sweeping outer brow arcs: `R_brow_out = 29.00`, `R_brow_in = 16.20` (`100%` `G1` tangent continuity)
  - Lateral wingtip & hook arcs: `R_tip_out = 15.60`, crisp inner fillets `R_in = 2.80` (matching SuperDex `2.80` & Everlink `2.82`)
  - Active bounds: `x ∈ [12.62, 115.38]` (`102.76 px`), `y ∈ [18.17, 109.83]` (`91.66 px`)
- **Clearspace & Minimum Size**:
  - Maintain clearspace equal to at least **`0.5 ×` the cap height** (`≥ 22 px` at `112 px` lockup height) around the mark and horizontal signature.
  - Minimum recommended reproduction size: `16 × 16 px` (standalone mark / favicon) and `160 px` width (horizontal lockup).
  - For 1-color monochrome reproduction (engraving, stamps, single-ink print), render both paths in solid `#0B0F19` (on light) or `#F8FAFC` (on dark); the `6.00 px` negative-space channel preserves full legibility without color separation.

---

## 3. Color System

All text and surface tokens meet WCAG AA contrast requirements on GitHub Light (`#FFFFFF`) and GitHub Dark (`#0D1117`).

| Role | Light Mode | Dark Mode | Usage |
|---|---|---|---|
| **Primary Ink** | `#0B0F19` (Obsidian) | `#F8FAFC` (Porcelain) | Upper sentinel blade, wordmark, diagram headings |
| **Brand Accent** | `#D97706` (Sentinel Amber) | `#F59E0B` (Signal Amber) | Lower sentinel blade, active verification borders & arrows |
| **Accent Text** | `#B45309` (Deep Amber) | `#F59E0B` (Signal Amber) | Small monospace labels & header rules (`≥ 5.02:1` on `#FFFFFF`) |
| **Accent Surface** | `#FFFBEB` | `#1C1508` | Highlighted 4-gate sandbox consensus card fill |
| **Secondary Ink** | `#475569` | `#8B949E` | Subtitles, secondary descriptions |
| **Muted Metadata** | `#64748B` | `#6E7681` | Monospace kickers, rules, annotations |
| **Hairline Border** | `#CBD5E1` / `#E2E8F0` | `#30363D` / `#21262D` | Diagram cards, editorial dividers |

---

## 4. Typography & Assets

- **Display Logotype**: `EverWatch` is set in **Geist Bold (`700`)** at `56.5 px` (`baseline y = 75.00`, `cap-height = 40.12 px`, identical to SuperDex) with custom optical display kerning across `E-v`, `r-W`, `W-a`, `a-t`, and `t-c`, converted directly to pure vector SVG `<path>` outlines (`nonzero` winding rule) so rendering is pixel-identical across every platform and browser without external webfont loading.
- **Technical Diagrams**: Use `ui-sans-serif` for card headings/body and `ui-monospace` (`letter-spacing: 0.8–1.4`) for uppercase Swiss editorial kickers, protocol tags, and status pills.

| File | Dimensions | Purpose |
|---|---|---|
| [`mark.svg`](mark.svg) | `128 × 128` | Standalone icon, avatar, and favicon |
| [`logo-light.svg`](logo-light.svg) | `431 × 112` | Horizontal signature for light backgrounds |
| [`logo-dark.svg`](logo-dark.svg) | `431 × 112` | Horizontal signature for dark backgrounds |
| [`architecture-light.svg`](architecture-light.svg) | `920 × 282` | Swiss-editorial topology diagram (light mode) |
| [`architecture-dark.svg`](architecture-dark.svg) | `920 × 282` | Swiss-editorial topology diagram (dark mode) |

### Usage Guardrails

- Do not stretch, skew, rotate, add drop shadows, apply gradients, or recolor the mark outside the approved Obsidian/Porcelain/Amber palette or 1-color monochrome.
- Do not substitute live `<text>` nodes inside `logo-light.svg` or `logo-dark.svg`; always use the outlined master SVGs above.
