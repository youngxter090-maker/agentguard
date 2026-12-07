import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from agentguard.cli import scan
from agentguard.policy import load_policy
from agentguard.reports import sarif


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def policy(self, settings):
        path = self.root / 'policy.toml'
        path.write_text('[agentguard]\n' + settings, encoding='utf8')
        return load_policy(path)

    def test_policy_rejects_typos(self):
        for setting in ['fail_on="BIG"', 'disabled=["typo"]', 'exclude="src"', 'bogus=1']:
            with self.subTest(setting=setting), self.assertRaises(ValueError):
                self.policy(setting)

    def test_exclusions_and_disabled(self):
        diff = '+++ b/src/x.py\n@@ -0,0 +1 @@\n+eval(x)'
        for settings in ['exclude=["src/*"]', 'disabled=["dynamic-execution"]']:
            self.assertEqual(scan(diff, self.policy(settings)), [])

    def test_ast_literals_and_calls(self):
        diff = '+++ b/x.py\n@@ -0,0 +1,3 @@\n+"eval(x)"\n+obj.eval(x)\n+eval (x)'
        self.assertEqual([f['line'] for f in scan(diff)], [3])

    def test_token_redaction_in_reports(self):
        token = 'ghp_' + 'A' * 36
        findings = scan('+++ b/a b\n@@ -0,0 +1 @@\n+' + token)
        result = sarif(findings)['runs'][0]['results'][0]
        self.assertEqual(result['ruleId'], 'github-token')
        self.assertEqual(result['locations'][0]['physicalLocation']['artifactLocation']['uri'], 'a%20b')
        self.assertNotIn(token, json.dumps([findings, result]))

    def test_staged_cli_and_ci_threshold(self):
        def run(*args):
            return subprocess.run(args, cwd=self.root, capture_output=True, env={
                **os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1])
            })
        self.assertEqual(run('git', 'init', '-q').returncode, 0)
        path = self.root / 'app.py'
        path.write_text('DEBUG = True\n')
        self.assertEqual(run('git', 'add', 'app.py').returncode, 0)
        path.write_text('print(1)\n')
        cmd = (sys.executable, '-m', 'agentguard.cli', '--staged', '--json')
        result = run(*cmd)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)[0]['severity'], 'LOW')
        self.policy('fail_on="HIGH"')
        self.assertEqual(run(*cmd, '--config', 'policy.toml').returncode, 0)
        self.assertEqual(run(*cmd, '--config', 'absent.toml').returncode, 2)
