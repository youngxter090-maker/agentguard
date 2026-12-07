# Architecture

AgentGuard reviews additions in a Git patch so the same policy can review
an agent's staged edit or a saved CI artifact. Gitleaks covers deeper
secret scanning across files and history. Bandit builds whole-file
Python ASTs. AgentGuard combines a smaller set of checks across these
categories and anchors findings to the changed lines.

- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Bandit](https://github.com/PyCQA/bandit)

The CLI requests a unified diff from Git or reads UTF-8 input. Hunk
counters track destination lines. The policy filters paths and rules.
The registry holds rule identifiers, compiled expressions, severity,
confidence and suggested fixes. Register a Rule from trusted Python code
before calling scan. TOML configuration loads data only.

Dynamic execution checks parse individual Python lines that match a
lexical candidate. Incomplete syntax falls back to the lexical match.
Multiline calls, aliases, data flow, invalid patches, binary and
unchanged code are outside the analysis. Treat patch inputs as bounded
in size because the CLI reads them into memory. Text, JSON and SARIF
render metadata only. The policy threshold controls the process exit code.
