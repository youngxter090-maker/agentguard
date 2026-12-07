import unittest
from agentguard.cli import scan

class ScanTests(unittest.TestCase):
    def test_added_only(self):
        diff = '+++ b/app.py\n@@ -1,2 +1,3 @@\n-eval(old)\n safe()\n+eval(new)\n+verify = False'
        self.assertEqual([(f['rule'], f['line']) for f in scan(diff)], [('dynamic-execution', 2), ('tls-disabled', 3)])
    def test_secret_not_echoed(self):
        result = scan('+++ b/config.py\n@@ -0,0 +1 @@\n+token = "abcdefghijklmnop"')
        self.assertEqual(result[0]['rule'], 'possible-secret')
        self.assertNotIn('abcdefghijklmnop', str(result))
    def test_clean(self):
        self.assertEqual(scan('+++ b/app.py\n@@ -0,0 +1 @@\n+print(1)'), [])
    def test_header_like_added_line(self):
        self.assertEqual(scan('+++ b/a\n@@ -0,0 +1 @@\n+++ eval(x)')[0]['file'], 'a')

    def test_quoted_git_path(self):
        diff = '+++ "b/caf\\303\\251\\tfile.py"\n@@ -0,0 +1 @@\n+eval(x)'
        self.assertEqual(scan(diff)[0]['file'], 'café\tfile.py')

    def test_plain_diff_with_multiple_files(self):
        diff = (
            '--- old.py\n+++ first.py\n@@ -0,0 +1 @@\n+++ eval(x)\n'
            '--- old.py\n+++ second file.py\t\n@@ -0,0 +10 @@\n+eval(x)\n'
        )
        self.assertEqual(
            [(finding['file'], finding['line']) for finding in scan(diff)],
            [('first.py', 1), ('second file.py', 10)],
        )

    def test_unicode_line_separator_does_not_end_diff_row(self):
        diff = '+++ b/app.py\n@@ -0,0 +1,2 @@\n+# comment\u2028eval(x)\n+eval(y)'
        self.assertEqual([finding['line'] for finding in scan(diff)], [1, 2])
