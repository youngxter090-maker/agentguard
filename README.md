# AgentGuard

A lightweight, local Git diff scanner for AI-assisted development. Review risky additions before committing. No API keys, telemetry, or network requests.

## Quick start

Requires Python 3.9+ and Git. Python 3.9 and 3.10 use tomli for TOML support. Clone the repository and install the CLI from source. Run the scanner from the Git working tree you want to check.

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
| 1 | A finding meets the failure threshold |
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

## Review policies and reports

Use a trusted TOML file with `agentguard --config policy.toml --staged`.
The default reports every finding and exits 1 for any match. The threshold
changes the exit decision while preserving findings below the threshold.
Use `OFF` for advisory-only CI. Unknown settings and rules produce exit 2.

```toml
[agentguard]
fail_on = "HIGH"
disabled = ["debug-enabled"]
exclude = ["vendor/*", "*.generated.py"]
```

Paths use case-sensitive shell patterns against the full repository-relative
path. A star can match directory separators. Severity increases from INFO
through LOW, MEDIUM, HIGH and CRITICAL. Confidence values are heuristic
rule weights between zero and one. Use `--sarif` for SARIF 2.1.0 or
`--json` for an array. Both include locations and remediation without
matched source. Reports include filenames, which may themselves be sensitive.

## Developer integrations

For pre-commit, add this entry to the `repos` list in
`.pre-commit-config.yaml`, replace REV with a reviewed commit SHA, then
run `pre-commit install`.

```yaml
- repo: https://github.com/youngxter090-maker/agentguard
  rev: REV
  hooks:
    - id: agentguard
```

On Linux GitHub-hosted runners, check out the target repository, generate
a UTF-8 patch from the intended base and head, then invoke the composite
action. Fetch both commits before generating the patch. Pin REV to a
reviewed AgentGuard commit. Keep the action and policy under trusted control.

```yaml
- uses: youngxter090-maker/agentguard@REV
  with:
    diff-file: changes.patch
```

For Claude Code, Codex and OpenCode, install the CLI in the development
environment. Add the following instruction to the project's CLAUDE.md
or AGENTS.md, as appropriate for the client.

> Before committing, run agentguard --staged. Review findings with the
> developer. If the command exits 2, report the input error.

These are shell-based integrations. The scanner covers staged changes
only when called with --staged. An agent instruction relies on the client
following it. Use CI for independent review.

[Architecture](docs/architecture.md) · [Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md) · [Changes](CHANGELOG.md)
