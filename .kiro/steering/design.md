---
inclusion: fileMatch
fileMatchPattern: "frontend/src/**/*.{tsx,css}"
---
# Design

Style: SOC console, clean and minimal. Think Linear (calm chrome) plus Datadog
(dense tables and charts). Desktop first, 1280px and up. Dark mode only.
Reason: analysts read many rows on large screens; a calm UI keeps alerts noticeable.

## Colours (keep the existing tokens in `index.css`; refine, do not replace)
- Background `#20252b`, but panels are flat with a 1px border, not neumorphic shadows.
- Text: primary `#f1f5f9`, secondary `#94a3b8`. Muted `#64748b` only for non-essential text.
- Accent blue `#60a5fa` for links and focus. Use one accent only.
- Severity: low `#60a5fa`, medium `#fbbf24`, high `#fb923c`, critical `#f87171`.
- Severity colours are the loudest thing on screen. Never use them for decoration.

## Type and spacing
- Fonts: Inter for text, JetBrains Mono for IPs, hashes and log lines.
- Base size 14px, table text 13px. Spacing on a 4px grid (4, 8, 12, 16, 24).
- Radius 6px for controls and cards (down from 12 to 18px). No heavy shadows.

## Components
- Use shared parts in `components/ui/` (SeverityBadge, StatCard, States) before writing new ones.
- Tables: dense rows (about 36px), sticky header, right-align numbers, mono for IPs.
- Every page needs loading, empty and error states. Reason: a blank page kills a demo.
- Never show raw IDs or stack traces to the user.

## Accessibility basics
- Text contrast at least WCAG AA (4.5:1). Check muted text against the background.
- Never use colour alone: pair severity colour with a label or icon.
- Visible focus ring on every interactive element. Keyboard reachable.
- Icon-only buttons get an `aria-label`. Inputs get a `<label>`.
