# EverWatch Brand Identity & Graphics Standards

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="logo-light.svg" />
  <img src="logo-light.svg" width="414" alt="EverWatch" />
</picture>

</div>

---

## 1. Brand Essence & Quartet Architecture

**EverWatch** is the autonomous active cyber-defense and self-healing watcher layer of the Evernode multichain architecture, completing a unified four-protocol Swiss-Modernist identity system alongside [Everlink](https://github.com/XRPLNick/everlink), [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), and [SuperDex](https://github.com/XRPLNick/superdex).

| Protocol | Role | Geometric Signature | Wordmark Style | Primary Accent |
|---|---|---|---|---|
| **Everlink** | Autonomous ILP/STREAM payment routing | Horizontal interlocking `45°` stadium chain-links (`C2`) | All-caps geometric sans | Signal Crimson (`#E11D48` / `#F43F5E`) |
| **Sovereign Mesh** | Programmable 12-chain BFT validator runtime | Five interlocking pentagonal vault blades (`C5`) | Two-tone spaced (`Bold` + Slate `Regular`) | Ice Cobalt (`#0284C7` / `#38BDF8`) |
| **SuperDex** | Autonomous 9-chain native BFT DEX | Vertical interlocking `45°` Atomic `S`-Nexus (`C2`) | Single-weight Geist `Bold` | Sovereign Emerald (`#059669` / `#10B981`) |
| **EverWatch** | Autonomous BFT active defense & 4-gate self-healing | Circular **Eclipse Radar Oculus** (`C2`) | Two-weight compound (`Regular` + **`Bold`**) | **Sentinel Amber** (`#D97706` / `#F59E0B`) |

Together, the four identities form an intentional **Crimson · Cobalt · Emerald · Amber** Swiss industrial signal quartet anchored on shared Obsidian (`#0B0F19`) and Porcelain (`#F8FAFC`) neutrals and a unified `112 px` lockup grid — with **four completely distinct geometric silhouettes** (chain-links, pentagon, vertical `S`, and circular eclipse reticle).

---

## 2. The Eclipse Radar Oculus Trademark (`mark.svg`)

Informed by Swiss-Modernist geometric reduction (*Paul Rand — Thoughts on Design*, *Jens Müller — LOGO Modernism*, *David Airey — Logo Design Love* & *Identity Designed*, and *Josef Müller-Brockmann — Grid Systems*), the mark rejects literal cybersecurity clichés (cartoon shields, padlocks, or anatomical eyeballs) in favor of an architectural circular eclipse reticle.

It is constructed analytically from pure circle-line intersections centered at `(64, 64)` within a `128 × 128` master canvas using **four** `180°`-rotationally symmetric (`C2`) outer watcher armor paths surrounding **one** central Sentinel Amber core:

- **Monumental Circular Silhouette (`R = 48.00`)**: The only circular/orbital symbol in the Evernode quartet, giving instant recognition at any scale from `16 × 16 px` favicons to large display headers.
- **Multi-Watcher Consensus Architecture**: Four detached obsidian armor segments — two massive opposing eclipse crescents and two peripheral radar bezel sectors (`14.00 px` thickness) — surround and guard a single central luminous application core (`r = 14.80`), visually encoding zero unilateral control.
- **Active Radar & Optical Aperture**: A `-38°`-tilted optical eye corridor intersects `0°`/`180°` horizontal equator horizon reticles and `-38°` diagonal radar scan beams (`G = 6.20 px` uniform negative-space cuts), unifying the concepts of active vigilance, real-time scanning, and containment.
- **Exact Construction Parameters**:
  - Outer perimeter circle: `R = 48.00` (active bounds `x ∈ [16.00, 112.00]`, `y ∈ [16.00, 112.00]`, `96.00 × 96.00 px`)
  - Peripheral watcher bezel inner radius: `R_b = 34.00` (`14.00 px` radial bezel width)
  - Central iris chamber radius: `R_c = 22.40` (`7.60 px` radial halo around the core)
  - Central Sentinel Amber core: `r_core = 14.80` at `(64, 64)`
  - Radar beam tilt & corridor offset: `θ = 38.0°`, `H = 18.00`, uniform reticle/beam slit `G = 6.20`
- **Clearspace & Minimum Size**:
  - Maintain clearspace equal to at least **`0.5 ×` the cap height** (`≥ 22 px` at `112 px` lockup height) around the mark and horizontal signature.
  - Minimum recommended reproduction size: `16 × 16 px` (standalone mark / favicon) and `160 px` width (horizontal lockup).
  - For 1-color monochrome reproduction (engraving, stamps, single-ink print), render all five elements in solid `#0B0F19` (on light) or `#F8FAFC` (on dark); the `7.60 px` central halo and `6.20 px` radar slits preserve complete separation without color.

---

## 3. Color System

All text and surface tokens meet WCAG AA contrast requirements on GitHub Light (`#FFFFFF`) and GitHub Dark (`#0D1117`).

| Role | Light Mode | Dark Mode | Usage |
|---|---|---|---|
| **Primary Ink** | `#0B0F19` (Obsidian) | `#F8FAFC` (Porcelain) | Eclipse armor segments, wordmark, diagram headings |
| **Brand Accent** | `#D97706` (Sentinel Amber) | `#F59E0B` (Signal Amber) | Central iris core, active verification borders & arrows |
| **Accent Text** | `#B45309` (Deep Amber) | `#F59E0B` (Signal Amber) | Small monospace labels & header rules (`≥ 5.02:1` on `#FFFFFF`) |
| **Accent Surface** | `#FFFBEB` | `#1C1508` | Highlighted 4-gate sandbox consensus card fill |
| **Secondary Ink** | `#475569` | `#8B949E` | Subtitles, secondary descriptions |
| **Muted Metadata** | `#64748B` | `#6E7681` | Monospace kickers, rules, annotations |
| **Hairline Border** | `#CBD5E1` / `#E2E8F0` | `#30363D` / `#21262D` | Diagram cards, editorial dividers |

---

## 4. Typography & Assets

- **Two-Weight Compound Display Logotype**: `Ever`**`Watch`** pairs **Geist Regular (`400`)** (`Ever`) directly with **Geist Bold (`700`)** (**`Watch`**) at `56.5 px` (`baseline y = 75.00`, `cap-height = 40.12 px`, aligned to the shared `112 px` quartet grid) with custom optical display kerning across `E-v`, `r-W`, `W-a`, `a-t`, and `t-c`. Both weights are converted directly to pure vector SVG `<path>` outlines (`nonzero` winding rule) so rendering is pixel-identical across every platform and browser without external webfont loading.
- **Technical Diagrams**: Use `ui-sans-serif` for card headings/body and `ui-monospace` (`letter-spacing: 0.8–1.4`) for uppercase Swiss editorial kickers, protocol tags, and status pills.

| File | Dimensions | Purpose |
|---|---|---|
| [`mark.svg`](mark.svg) | `128 × 128` | Standalone icon, avatar, and favicon |
| [`logo-light.svg`](logo-light.svg) | `414 × 112` | Horizontal signature for light backgrounds |
| [`logo-dark.svg`](logo-dark.svg) | `414 × 112` | Horizontal signature for dark backgrounds |
| [`architecture-light.svg`](architecture-light.svg) | `920 × 282` | Swiss-editorial topology diagram (light mode) |
| [`architecture-dark.svg`](architecture-dark.svg) | `920 × 282` | Swiss-editorial topology diagram (dark mode) |

### Usage Guardrails

- Do not stretch, skew, rotate, add drop shadows, apply gradients, or recolor the mark outside the approved Obsidian/Porcelain/Amber palette or 1-color monochrome.
- Do not substitute live `<text>` nodes inside `logo-light.svg` or `logo-dark.svg`; always use the outlined master SVGs above.
