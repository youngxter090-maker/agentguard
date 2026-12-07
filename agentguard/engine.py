import ast
import re
from dataclasses import dataclass

PATTERNS = {
    'possible-secret': re.compile(r'''(?i)(?:api[_-]?key|password|secret|token)\s*[:=]\s*["'][^"'\s]{12,}["']'''),
    'private-key': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    'unsafe-shell': re.compile(r'\bshell\s*=\s*True\b|\bos\.system\s*\('),
    'dynamic-execution': re.compile(r'\b(?:eval|exec)\s*\('),
    'tls-disabled': re.compile(r'\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false'),
    'destructive-command': re.compile(r'\brm\s+-(?:rf|fr)\s|\bDROP\s+(?:TABLE|DATABASE)\b', re.I),
}

@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    confidence: float
    remediation: str
    pattern: re.Pattern


REGISTRY = {}


def register(rule):
    from .policy import LEVELS
    if (rule.id in REGISTRY or rule.severity not in LEVELS[:-1]
            or not 0 <= rule.confidence <= 1):
        raise ValueError('invalid or duplicate rule')
    REGISTRY[rule.id] = rule


for rule_id, severity, confidence, advice in [
    ('possible-secret', 'HIGH', .70, 'Move credentials to a secret store.'),
    ('private-key', 'CRITICAL', .98, 'Remove private key material and review rotation.'),
    ('unsafe-shell', 'HIGH', .80, 'Use an argument list and disable the shell.'),
    ('dynamic-execution', 'HIGH', .80, 'Replace dynamic evaluation with explicit operations.'),
    ('tls-disabled', 'HIGH', .90, 'Configure a trusted certificate authority.'),
    ('destructive-command', 'MEDIUM', .75, 'Review scope and confirm recovery is possible.'),
]:
    register(Rule(rule_id, severity, confidence, advice, PATTERNS[rule_id]))

register(Rule('github-token', 'CRITICAL', .95, 'Revoke exposed tokens and use a secret store.',
              re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,}\b')))
register(Rule('debug-enabled', 'LOW', .60, 'Disable debug mode in production.',
              re.compile(r'^\s*DEBUG\s*=\s*True\b')))


def detect(path, source):
    for rule in REGISTRY.values():
        if not rule.pattern.search(source):
            continue
        if path.endswith('.py') and rule.id == 'dynamic-execution':
            try:
                tree = ast.parse(source.strip())
            except (SyntaxError, ValueError, RecursionError):
                pass  # A partial statement in a diff still merits lexical review.
            else:
                if not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                           and n.func.id in ('eval', 'exec') for n in ast.walk(tree)):
                    continue
        yield rule
