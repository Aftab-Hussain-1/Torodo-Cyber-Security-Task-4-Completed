# Task 4: SBOM Vulnerability Triage Tool

Finds known security holes in the booking-web and booking-api programs and puts them in order. All data is fictional (Torodo training kit).

## Run (Python 3.10+, no extra libraries, works offline)

    python triage.py                 # lists all parts, writes out/holes.csv and out/top5.md
    python -m unittest -v            # six version-comparison tests

## Results

- `out/top5.md`: the first five updates (what, to which version, who, by when)
- `out/holes.csv`: every hole with the repaired version
- `MANAGER-REPORT.md`: one page for a non-technical manager

## Method

1. Read every part in each SBOM, including parts nested inside other parts.
2. Read both warning feeds; join alias IDs; ignore withdrawn warnings.
3. A part has a hole if its version is inside the warning's affected range.
4. The repaired version is the lowest newer stable release with no known hole.
5. Order: used in attacks, then internet-facing, then severity score.
6. Deadlines follow the priority rules in the company procedure, counted from 1 December 2026 (or from the date an old ticket was opened).
7. A partner's "not affected" statement counts only if it gives a valid reason.

Built with help from an AI tool (Claude).
