#!/usr/bin/env python3
"""CSS !important budget gate (roadmap Phase 0).

The Console design layers (console.css / polish.css / orbit.css) override
style.css with !important. That count may only shrink: this check fails CI
when it grows past the measured v7.3 baseline, so new overrides must win by
specificity/order instead. Lower BASELINE in the same PR that removes some.
"""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Measured 2026-12-15: v8.2 total was 237, v8.3 Nest fell to 199.
# v8.4 Stitch removed the console/orbit flags its layer supersedes
# (app frame, header, panels, icon buttons), so the total fell to
# 160 (console.css 51, nest.css 18, orbit.css 66, polish.css 15,
# stitch.css 0, style.css 9); the budget equals the count, then shrinks.
BASELINE = 159


def count_important(root=ROOT):
    counts = {}
    for path in sorted((pathlib.Path(root) / 'desktop' / 'ui').glob('*.css')):
        counts[path.name] = path.read_text().count('!important')
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=int, default=BASELINE)
    parser.add_argument('--root', default=str(ROOT))
    args = parser.parse_args(argv)
    counts = count_important(args.root)
    total = sum(counts.values())
    for name, count in counts.items():
        print(f'{name}: {count}')
    print(f'total !important: {total} (budget {args.baseline})')
    if total > args.baseline:
        print('FAIL: !important count grew past the budget; win by specificity '
              'or lower existing overrides instead.', file=sys.stderr)
        return 1
    if total < args.baseline:
        print(f'note: {args.baseline - total} under budget; lower BASELINE in '
              'scripts/css_important_budget.py to lock in the gain.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
