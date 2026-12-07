import argparse
import codecs
import json
import re
import subprocess
import sys

from .engine import detect
from .policy import Policy, load_policy, LEVELS
from .reports import sarif

HUNK_HEADER = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def parse_path(header):
    path = header.split('\t', 1)[0]
    if path.startswith('"') and path.endswith('"'):
        # Git quotes special bytes using C-style escapes, including octal.
        with_escapes = path[1:-1].encode('utf-8')
        try:
            path = codecs.escape_decode(with_escapes)[0].decode('utf-8', errors='replace')
        except ValueError:
            pass
    return path.removeprefix('b/')


def scan(diff, policy=None):
    policy = policy or Policy()
    findings = []
    path = None
    line = old_remaining = new_remaining = 0
    for row in diff.split('\n'):
        row = row.removesuffix('\r')
        if row.startswith('diff --git '):
            path = None
            old_remaining = new_remaining = 0

        match = HUNK_HEADER.match(row)
        if match:
            _, old_count, new_start, new_count = match.groups()
            line = int(new_start)
            old_remaining = int(old_count or 1)
            new_remaining = int(new_count or 1)
        elif not (old_remaining or new_remaining):
            if row.startswith('+++ '):
                path = parse_path(row[4:])
        elif row.startswith('+') and new_remaining:
            if path and path != '/dev/null' and policy.includes(path):
                for rule in detect(path, row[1:]):
                    if rule.id not in policy.disabled:
                        findings.append(dict(rule=rule.id, file=path, line=line,
                                             severity=rule.severity, confidence=rule.confidence,
                                             remediation=rule.remediation))
            line += 1
            new_remaining -= 1
        elif row.startswith('-') and old_remaining:
            old_remaining -= 1
        elif row.startswith(' ') and old_remaining and new_remaining:
            line += 1
            old_remaining -= 1
            new_remaining -= 1
    return findings


def main():
    parser = argparse.ArgumentParser(description='Scan tracked Git changes for risky patterns.')
    parser.add_argument('--staged', action='store_true', help='Scan staged changes only')
    parser.add_argument('--json', action='store_true', help='Output JSON')
    parser.add_argument('--diff-file', help='Scan a saved unified Git diff instead')
    parser.add_argument('--sarif', action='store_true', help='Write SARIF 2.1.0')
    parser.add_argument('--config', help='Path to a trusted TOML policy')
    args = parser.parse_args()
    if args.json and args.sarif:
        parser.error('choose one output format')
    try:
        policy = load_policy(args.config)
        if args.diff_file:
            with open(args.diff_file, encoding='utf-8', newline='') as f:
                diff = f.read()
        else:
            cmd = [
                'git', 'diff', '--patch', '--no-ext-diff', '--no-textconv',
                '--no-color', '--src-prefix=a/', '--dst-prefix=b/', '--no-relative',
                '--output-indicator-new=+', '--output-indicator-old=-',
                '--output-indicator-context= ', '--submodule=short',
            ]
            cmd += ['--cached'] if args.staged else ['HEAD', '--']
            result = subprocess.run(cmd, check=True, capture_output=True)
            diff = result.stdout.decode('utf-8', errors='replace')
    except (OSError, ValueError, subprocess.CalledProcessError):
        print('Unable to load policy or diff. Check the input and Git working directory.', file=sys.stderr)
        return 2
    findings = scan(diff, policy)
    if args.sarif:
        print(json.dumps(sarif(findings), indent=2))
    elif args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            path = f['file']
            display_path = path if path.isprintable() else ascii(path)
            print(f"{display_path}:{f['line']}: {f['severity']} {f['rule']} — {f['remediation']}")
        print(f'{len(findings)} potential issue(s).')
    return int(any(LEVELS.index(f['severity']) >= LEVELS.index(policy.fail_on) for f in findings))

if __name__ == '__main__':
    sys.exit(main())
