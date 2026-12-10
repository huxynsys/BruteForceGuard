---
inclusion: fileMatch
fileMatchPattern: "frontend/src/**/*.{tsx,css}"
---
# Design

Style: SOC console, clean and minimal, LIGHT theme (decided by the owner after
seeing the running app). Flat white cards, 1px borders, dense tables, red accent.
Desktop first, 1280px and up. Do not add a dark mode or restyle the app.
Reason: the shipped look is already polished; changing it risks the demo.

## Where the real tokens live
`frontend/src/index.css` has two `:root` blocks. The FIRST (dark, blue) is unused
and overridden. The SECOND (near line 1044) is the live theme. Edit that one only.

## Colours (live theme)
- Page `#f5f7f8`, cards `#ffffff`, text `#17202a`, secondary text `#66727d`.
- Muted text `#667380` and accent red `#cc3d31`: darkened to reach WCAG AA (4.5:1).
- Severity: low `#62a5a0`, medium `#d79b21`, high `#e07d32`, critical `#c83232`.
- Severity colours mark severity only. Their small text needs a label, never colour alone.

## Type and spacing
- Fonts: `--font-sans` (Aptos, Segoe UI) and `--font-mono` for IPs and log lines.
- Base size 14px, table text 13px. Spacing on a 4px grid. Radius 6px, controls 4px.

## Components
- Reuse `components/ui/` (SeverityBadge, StatCard, States) before writing new ones.
- Every page needs loading, empty and error states. Reason: a blank page kills a demo.
- Never show raw IDs or stack traces. Form inputs need a visible 1px border (3:1).

## Accessibility basics
- Text contrast at least 4.5:1. Check any new colour pair before using it.
- Visible focus ring on every interactive element, keyboard reachable.
- Icon-only buttons get an `aria-label`. Inputs get a `<label>`.
- Charts animate on load: wait about 2 seconds before screenshots or demos.

## Page layout and controls (added with the UI polish)
- `Layout.tsx` wraps every page in `.page-content`: one padded column with an 18px gap.
  Pages return sibling blocks (toolbar, summary, card); do NOT add page padding or
  bottom margins to them. The older rule `.main > *:not(.topbar)` once padded every
  sibling separately, which stretched cards to the screen edge.
- The last section of `index.css` ("UI polish") owns the form controls: inputs and
  selects use a `#7b8791` 1px border (3:1), buttons are flat and bordered, the selected
  tab is solid dark. Put control changes there, not in the older `neo-` rules above it.
- Severity colours come from the `--severity-*` tokens everywhere, including charts.

## UX laws applied (keep following them)
- Jakob's law: use the pattern users know from other tools. Top bar: status on the left,
  then a divider, then who you are and a separate labelled "Sign out". Never make a
  username a hidden log-out button. Detail pages keep a "Back to ..." link.
- Hick's law: show only choices that are valid now. An alert row offers just the moves its
  status allows (open: Acknowledge, Resolve; acknowledged: Resolve, Reopen; closed: Reopen,
  admin only), with the likely next step filled in (`neo-button--primary`). Long forms
  (Settings thresholds) are collapsible groups; a group holding an error opens itself.
- Fitts's law: frequent targets are at least 32px high (buttons 36px, nav 42px, tabs 38px,
  44px on narrow screens). Whole table rows are clickable where they open details.
- Proximity: things that belong together sit together. Filters left, Refresh/Export right
  (`toolbar-end`). The result count and status chips (`list-head`) sit directly above the
  table they describe. Pager: info on the left, the four buttons as one group on the right.
  In a form, label, input and hint form one unit with more space between units.
