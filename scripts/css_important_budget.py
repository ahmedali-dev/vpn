#!/usr/bin/env python3
"""CSS !important budget gate.

The only allowed use is `[hidden] { display: none }` in base.css, so the
hidden attribute always wins. Win by specificity or file order instead.
"""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASELINE = 1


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
