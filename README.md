# AgentGuard

A lightweight, local, dependency-free Git diff scanner for AI-assisted development. Review risky additions before committing. No API keys, telemetry, or network requests.

## Quick start

Requires Python 3.9+ and Git. Clone the repository and install the CLI from source. Run the scanner from the Git working tree you want to check.

```sh
git clone https://github.com/youngxter090-maker/agentguard.git
cd agentguard
python -m pip install .
agentguard --staged
agentguard --json
```

By default, AgentGuard scans staged and unstaged tracked changes against
`HEAD`. This mode requires an initial commit. Use `--staged` to scan only
the index, including before the first commit. Stage new files to include
them in the scan.

To scan a saved diff, pass `--diff-file PATH`. The file should be a UTF-8
unified diff such as the output of `git diff --no-color HEAD`. The
`--json` flag produces an array of findings, each with `rule`, `file`,
and `line` fields. Line numbers refer to the new version of the file.

| Exit code | Meaning |
| --- | --- |
| 0 | No patterns matched |
| 1 | Potential issues found |
| 2 | Invalid arguments or unable to read the diff |

## Checks

Potential hardcoded credentials, private key markers, unsafe shell execution, dynamic execution, disabled TLS verification, and destructive command patterns. Reports file and line without echoing matched secrets.

## Limitations

This is a heuristic prototype, not a security boundary or a comprehensive secret scanner. False positives and false negatives are expected. Binary files, unchanged code, and semantic vulnerabilities are not analyzed. Review findings manually; use established security tools alongside it.

## Contributing

Open an issue with the AgentGuard, Python, and Git versions, a minimal
diff that reproduces the behavior, and the expected result. Use synthetic
credentials in examples. For a code change, fork the repository and open
a pull request with an explanation and a regression test when the change
fixes a bug.

Run the test suite locally before submitting a pull request.

```sh
python -m unittest discover -s tests -v
```

## License

MIT.
