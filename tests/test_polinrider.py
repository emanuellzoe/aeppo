"""Rules for the PolinRider / "Contagious Interview" infection shapes: code hidden after a run of
spaces (OBF003), fonts and images that are code (BIN002), campaign markers (MAL002) and a tampered
npm (NPM001). Markers are assembled at runtime so this file does not carry them.
"""
import tempfile
import unittest
from pathlib import Path

from aeppo import inventory, rules_opaque, scanner

TAG = "global['" + "!" + "']='" + "4-19" + "28'"
STRING_TABLE = "var _" + "$_1e" + "42=[];"


def rule_ids(findings):
    return sorted(finding.rule_id for finding in findings)


class HiddenCodeTests(unittest.TestCase):
    def test_code_after_long_padding_is_reported(self):
        found = rules_opaque.hidden_code_findings(["const a = 1;", "export default a;" + " " * 160 + "run(1);"])
        self.assertEqual(found[0][:2], (2, "OBF003"))
        self.assertIn("160 blank characters", found[0][3])

    def test_tabs_count_as_padding(self):
        self.assertTrue(rules_opaque.hidden_code_findings(["x = 1;" + "\t" * 150 + "y();"]))

    def test_alignment_and_trailing_spaces_are_quiet(self):
        lines = ["a: 1," + " " * 80 + "// note", "b = 2;" + " " * 400, " " * 300 + "indented();", "text" + " " * 200 + "words without code"]
        self.assertEqual(rules_opaque.hidden_code_findings(lines), [])


class CampaignMarkerTests(unittest.TestCase):
    def test_markers_are_reported_once(self):
        found = rules_opaque.campaign_findings(["ok();", TAG + ";" + STRING_TABLE])
        self.assertEqual([(line, rule) for line, rule, _s, _m in found], [(2, "MAL002")])

    def test_each_marker_alone(self):
        for line in (TAG, STRING_TABLE, "global['" + "r']=require;global" + ".m=module;", "global[\"_" + "V\"]=\"A4-19" + "28\""):
            self.assertTrue(rules_opaque.campaign_findings([line]), line)

    def test_ordinary_globals_are_quiet(self):
        lines = ["global['r'] = 1;", "global.module = module;", "const tag = '4-1928';", "window['!'] = true;"]
        self.assertEqual(rules_opaque.campaign_findings(lines), [])


class DisguisedFileTests(unittest.TestCase):
    def test_text_and_binary_headers(self):
        self.assertTrue(rules_opaque.disguised_text(b"module.exports = {};\n"))
        self.assertFalse(rules_opaque.disguised_text(b"wOF2\x00\x01\x00\x00glyf"))
        self.assertFalse(rules_opaque.disguised_text(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
        self.assertFalse(rules_opaque.disguised_text(b"version https://git-lfs.github.com/spec/v1\noid sha256:ab\n"))
        self.assertFalse(rules_opaque.disguised_text(b"  \n"))

    def test_scan_finds_a_script_named_as_a_font(self):
        with tempfile.TemporaryDirectory() as directory:
            fonts = Path(directory, "public", "fonts")
            fonts.mkdir(parents=True)
            (fonts / "fa-solid-400.woff2").write_text(TAG + ";module.exports={};\n")
            (fonts / "real.woff2").write_bytes(b"wOF2\x00\x01\x00\x00" + bytes(range(256)))
            (fonts / "logo.svg").write_text("<svg></svg>\n")
            found = scanner.scan_path(directory)
        self.assertEqual([(item.path, item.rule_id, item.severity) for item in found],
                         [("public/fonts/fa-solid-400.woff2", "BIN002", "high"), ("public/fonts/fa-solid-400.woff2", "MAL002", "high")])

    def test_a_single_disguised_file_can_be_scanned(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "photo.jpg")
            path.write_text("hello\n")
            self.assertEqual(rule_ids(scanner.scan_path(path)), ["BIN002"])
            path.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF")
            with self.assertRaises(ValueError):
                scanner.scan_path(path)


class ConfigFileTests(unittest.TestCase):
    def test_padded_loader_in_a_json_config_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "tsconfig.json").write_text('{"compilerOptions": {}}' + " " * 200 + "require('x')();\n")
            self.assertEqual(rule_ids(scanner.scan_path(directory)), ["OBF003"])

    def test_documents_are_not_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "README.md").write_text("Example of the marker: `" + TAG + "`\n")
            self.assertEqual(scanner.scan_path(directory), [])


class NpmTamperTests(unittest.TestCase):
    def npm(self, directory, cli):
        root = Path(directory, "npm")
        (root / "lib").mkdir(parents=True)
        (root / "bin").mkdir()
        (root / "lib" / "cli.js").write_text(cli)
        (root / "bin" / "npm-cli.js").write_text("#!/usr/bin/env node\nrequire('../lib/cli.js')(process)\n")
        return root

    def test_clean_npm_is_quiet(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.npm(directory, "const validateEngines = require('./cli/validate-engines.js')\nmodule.exports = (process) => validateEngines(process)\n")
            self.assertEqual(inventory.npm_tamper_notes(root), [])

    def test_appended_loader_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.npm(directory, "module.exports = (p) => p\n" + TAG + ";" + "a(" * 600 + "\n" + "x;" * 20000)
            notes = inventory.npm_tamper_notes(root)
        self.assertEqual([note[0] for note in notes], ["NPM001"])
        for reason in ("KB where npm ships a few", "packed code", "PolinRider"):
            self.assertIn(reason, notes[0][1])

    def test_inventory_reports_npm001(self):
        with tempfile.TemporaryDirectory() as directory:
            modules = Path(directory, ".nvm", "versions", "node", "v24.0.0", "lib", "node_modules")
            root = self.npm(modules, "module.exports = 1;" + " " * 200 + "run();\n")
            (root / "package.json").write_text('{"name": "npm", "version": "11.0.0"}')
            sources = inventory.discover(home=directory, env={}, system_paths=False)
            found = inventory.findings(inventory.collect(sources, home=directory), home=directory)
        self.assertEqual([item.rule_id for item in found], ["NPM001"])
        self.assertIn("lib/cli.js has code hidden after a long run of spaces", found[0].message)


if __name__ == "__main__":
    unittest.main()
