# Contributing

Install from a checkout with `python -m pip install -e .`. Run
`python -m unittest discover -s tests -v` before opening a pull request.
Describe the behavior change and supply a minimal regression fixture.
Use synthetic secrets and local temporary repositories.

Starter contributions include regression cases for multiline Python calls,
language-specific shell false positives, and fixtures for Git rename
and copy patches. Before adding a rule, document its expected signal,
severity, remediation and a representative clean counterexample.
