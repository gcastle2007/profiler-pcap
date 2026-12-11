# AGENTS.md

Guidance for coding agents working in profiler-pcap, the offline pcap
analysis fork of wlanpi-profiler.

## Every change

- Comments explain why, not what. Keep a comment only for what the code
  cannot show: an outside constraint with its source, a `TODO` with an issue
  link, or a `ponytail:` note. No commented-out code, banners or change
  narration. The `comment lint` CI job checks added lines with
  `comment_lint.py` from WLAN-Pi/developers; `comment-ok: <reason>` on a line
  allows a real exception.
- Subtract before you add: remove first, then build. Delete the dead code,
  unused dependencies and stale docs that a change makes obsolete before
  adding new ones.

## Deliberate shortcuts

Mark any deliberate simplification that cuts a real corner with a known ceiling
(naive heuristic, phy-wide instead of per-band, global lock, O(n^2) scan) with a
`ponytail:` comment naming the ceiling and the upgrade path:

```python
# ponytail: phy-wide, not per-band; split by "Band N:" if a phy ever
# advertises HE/EHT AP on one band only.
```

Do not use any other marker (`shortcut:`, `HACK:`, `XXX:`) for this. `TODO:` is
for missing work, not for a working simplification.

Find the ledger with: `rg -n "ponytail:" profiler tests`

## Verify

- `python -m pytest -q` (CI runs it on Ubuntu and Windows)
- `ruff check profiler tests && ruff format --check profiler tests && mypy profiler`
- The `analyze_*` methods in `profiler/profiler.py` come from wlanpi-profiler
  unchanged except for the removed `--no11r/--no11ax/--no11be` reporting
  switches. A change there must keep every sample in `tests/pcaps` producing
  the same capabilities, or say why it differs.
- A `--pdf` change is verified by opening the PDF, not only by the tests:
  they check the file name and header, not the layout.
