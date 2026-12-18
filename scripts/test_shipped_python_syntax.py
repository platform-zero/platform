"""Parse shipped native adapters and runtime helpers without importing or executing them."""
import ast
from pathlib import Path
import unittest

WORKSPACE = Path(__file__).resolve().parents[1]
SOURCE_DIRS = (
    'scripts',
    'compiler/src/main/resources/runtime',
    'graph/resources/fragments',
    'graph/components',
    'image',
    'workplace',
    'qualification/scripts',
    'qualification/full_stack',
    'qualification/journey_core',
    'qualification/journey_poc',
    'qualification/journeys',
    'qualification/integrity',
)


class ShippedPythonSyntaxTest(unittest.TestCase):
    def test_all_shipped_python_parses_before_native_invocation(self):
        seen = set()
        for directory in SOURCE_DIRS:
            sources = sorted(p for p in (WORKSPACE / directory).rglob('*.py') if '__pycache__' not in p.parts)
            self.assertTrue(sources, f'No Python sources found in {directory}')
            for source in sources:
                self.assertNotIn(source, seen)
                seen.add(source)
                with self.subTest(source=str(source.relative_to(WORKSPACE))):
                    ast.parse(source.read_bytes(), filename=str(source))
        self.assertGreaterEqual(len(seen), 280)


if __name__ == '__main__':
    unittest.main()
