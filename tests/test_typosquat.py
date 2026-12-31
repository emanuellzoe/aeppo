import tempfile
import unittest
from pathlib import Path

from aeppo import scanner, typosquat


class LookalikeTests(unittest.TestCase):
    def test_typing_slips_of_popular_names(self):
        cases = {
            ("npm", "expresss"): "express",        # letter typed twice
            ("npm", "expres"): "express",          # letter left out
            ("npm", "axois"): "axios",             # neighbours swapped
            ("npm", "reaxt"): "react",             # neighbouring key
            ("npm", "crossenv"): "cross-env",      # separator dropped
            ("npm", "@typescript_eslint/parser"): "@typescript-eslint/parser",
            ("PyPI", "reqeusts"): "requests",
            ("PyPI", "Djnago"): "django",          # PyPI names are case-insensitive
            ("PyPI", "numpyy"): "numpy",
        }
        for (ecosystem, name), target in cases.items():
            with self.subTest(name=name):
                self.assertEqual(typosquat.lookalike(ecosystem, name), target)

    def test_real_packages_and_unrelated_changes_are_quiet(self):
        for ecosystem, name in [
            ("npm", "react"), ("npm", "preact"),      # both popular
            ("npm", "prompt"),                        # plural s
            ("npm", "vue2"),                          # versioned fork
            ("npm", "ws"), ("npm", "axi"),            # too short to compare
            ("PyPI", "requests"), ("PyPI", "python_dateutil"),  # same name once normalized
            ("PyPI", "websocket"),
            ("npm", "zzzzzzzz-unrelated"),
        ]:
            with self.subTest(name=name):
                self.assertIsNone(typosquat.lookalike(ecosystem, name))

    def test_typo_kinds(self):
        self.assertTrue(typosquat.typo("lodahs", "lodash"))
        self.assertFalse(typosquat.typo("batch", "watch"))     # first letter changed
        self.assertFalse(typosquat.typo("leven", "level"))     # n and l are far apart
        self.assertFalse(typosquat.typo("ofetch", "fetch"))    # unrelated first letter added
        self.assertTrue(typosquat.typo("ffetch", "fetch"))     # first letter typed twice
        self.assertFalse(typosquat.typo("expresss", "expresss"))


class ManifestTests(unittest.TestCase):
    def test_package_json_sections_and_aliases(self):
        lines = '''{
  "dependencies": {"expresss": "^4"},
  "peerDependencies": {"reacct": "^18"},
  "devDependencies": {"my-lodash": "npm:lodash@^4", "bad": "npm:lodahs@1"}
}'''.splitlines()
        found = typosquat.package_json(lines)
        self.assertEqual([line for line, _ in found], [2, 3, 4])
        self.assertIn("'lodahs'", found[2][1])
        self.assertEqual(typosquat.package_json(["not json"]), [])

    def test_requirements_skips_options_and_urls(self):
        lines = ["-r base.txt", "--index-url https://example.invalid", "reqeusts>=2  # http", "git+https://example.invalid/x", "djnago @ https://example.invalid/d.whl", "flask"]
        self.assertEqual([line for line, _ in typosquat.requirements(lines)], [3])

    def test_pyproject_lists(self):
        lines = '''[build-system]
requires = ["setuptools", "wheell"]

[project]
name = "reqeusts"
description = "not a dependency: djnago"
dependencies = ["requests[socks]>=2", "djnago"]
optional-dependencies = { }

[project.optional-dependencies]
dev = [
  "pytestt",
]

[tool.poetry.dependencies]
python = "^3.9"
numpyy = "^2"

[tool.black]
line-length = 100
'''.splitlines()
        found = [line for line, _ in typosquat.pyproject(lines)]
        self.assertEqual(found, [2, 7, 12, 17])

    def test_scan_reports_dep008(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "requirements-test.txt").write_text("reqeusts==2.32.3\n", encoding="utf-8")
            findings = scanner.scan_path(folder)
        self.assertEqual([(item.rule_id, item.line, item.severity) for item in findings], [("DEP008", 1, "medium")])

    def test_lists_are_packaged(self):
        self.assertGreater(len(typosquat._ranked("npm")), 10000)
        self.assertGreater(len(typosquat._ranked("PyPI")), 10000)
        self.assertEqual(typosquat._ranked("PyPI")[0], typosquat.python_name(typosquat._ranked("PyPI")[0]))


if __name__ == "__main__":
    unittest.main()
