#!/usr/bin/env python3
"""Loopback benchmark harness (roadmap Phase 11).

Runs the existing ignored Rust loopback benchmark (SOCKS -> SSH pool ->
echo) and records a machine-readable result row. Numbers are loopback-only
and comparative (copy-buffer / session-pool / core changes), never WAN
throughput claims. See docs/vpn-stability-testing.md for netem profiles
and the results-table template.

  python3 scripts/benchmark.py [--output dist/benchmark.json] [--dry-run]
"""
import argparse
import datetime
import json
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMAND = ['cargo', 'test', '--locked', '--lib', 'benchmark',
           '--', '--ignored', '--nocapture']


def result_row(output, returncode, when=None):
    lines = [line for line in output.splitlines()
             if any(word in line.lower() for word in
                    ('benchmark', 'mbit', 'mb/s', 'throughput', 'latency', 'p50', 'p95'))]
    return {
        'timestamp': when or datetime.datetime.now(
            datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'platform': platform.platform(),
        'machine': platform.machine(),
        'command': ' '.join(COMMAND),
        'returncode': returncode,
        'benchmark_lines': lines,
        'note': 'Loopback only; comparative, not a WAN throughput claim.',
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=str(ROOT / 'dist' / 'benchmark.json'))
    parser.add_argument('--dry-run', action='store_true',
                        help='Print the command and result shape without running cargo')
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(result_row('', 0), indent=2))
        return 0
    proc = subprocess.run(COMMAND, cwd=ROOT, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sys.stdout.write(proc.stdout)
    row = result_row(proc.stdout, proc.returncode)
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    history = []
    if output.is_file():
        try:
            history = json.loads(output.read_text())
            if not isinstance(history, list):
                history = [history]
        except ValueError:
            history = []
    history.append(row)
    output.write_text(json.dumps(history, indent=2) + '\n')
    print(f'Appended benchmark row to {output}')
    return proc.returncode


if __name__ == '__main__':
    sys.exit(main())
