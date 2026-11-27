"""Source-only regression for the ntfy WEB adapter's transitive local-helper pin."""
import json
from pathlib import Path
import re
import unittest


SUITE = Path(__file__).resolve().parents[1]
LOCAL_IMPORT = re.compile(r"(?m)^\s*(?:from|import)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")
SIBLING = re.compile(r"\b(?:with_name|sibling)\(\s*['\"]([a-zA-Z0-9_-]+\.(?:py|java|sh|cjs|mjs|json))['\"]\s*\)")


def missing_local_helpers(case, pinned):
    """Follow this case's real local Python imports and literal sibling files."""
    pending = [case['adapter']] + [f for f in case['runnerFiles'] if f.startswith('runners/') and f.endswith('.py')]
    seen, missing = set(), set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        path = SUITE / name
        text = path.read_text()
        dependencies = {path.parent / (m.group(1) + '.py') for m in LOCAL_IMPORT.finditer(text)}
        dependencies.update(path.parent / m.group(1) for m in SIBLING.finditer(text))
        for candidate in dependencies:
            if candidate.is_file() and candidate.resolve().is_relative_to(SUITE.resolve()):
                relative = candidate.relative_to(SUITE).as_posix()
                if relative not in pinned:
                    missing.add(relative)
                elif relative.endswith('.py'):
                    pending.append(relative)
    return missing


class NtfyWebDependencyClosure(unittest.TestCase):
    def test_exact_ntfy_web_restored_identity_helper_is_pinned_transitively(self):
        cases = json.loads((SUITE / 'cases/manifest.json').read_text())['cases']
        selected = [c for c in cases if (c['serviceId'], c['journey'], c['surface'], c['variant']) ==
                    ('ntfy', 'workflow', 'WEB', 'BROWSER')]
        self.assertEqual(len(selected), 1)
        case = selected[0]
        self.assertEqual(case['adapter'], 'runners/ntfy-browser.py')
        helper = 'runners/d05_identity_common.py'
        source = (SUITE / 'runners/keykeeper-browser.py').read_text()
        self.assertRegex(source, r'(?m)^\s*from d05_identity_common import restore_admission\s*$')
        self.assertIn('runners/keykeeper-browser.py', case['runnerFiles'])
        pinned = {case['runner'], case['adapter'], *case['runnerFiles']}
        self.assertIn(helper, pinned)
        self.assertEqual(missing_local_helpers(case, pinned), set())
        self.assertEqual(missing_local_helpers(case, pinned - {helper}), {helper})


if __name__ == '__main__':
    unittest.main()
