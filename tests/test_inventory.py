"""aeppo inventory: reads metadata from a fake home directory; never runs a tool or uses the network."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath

from aeppo import inventory, osv

from test_osv import FakeOSV, record


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def package_json(path, name, version, **extra):
    write(path / "package.json", json.dumps(dict(name=name, version=version, **extra)))


PNPM_LOCK = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      demo-deploy:\n        version: 2.0.0\n\npackages:\n\n  demo-deploy@2.0.0:\n    resolution: {integrity: x}\n\n  undici@5.28.4:\n    resolution: {integrity: y}\n"


class FakeHome:
    def __init__(self):
        self.directory = tempfile.TemporaryDirectory()
        home = self.home = Path(self.directory.name)
        npm = home / ".nvm" / "versions" / "node" / "v24.0.0" / "lib" / "node_modules"
        package_json(npm / "demo-cli", "demo-cli", "1.0.0")
        package_json(npm / "demo-cli" / "node_modules" / "left-pad", "left-pad", "1.3.0")
        package_json(npm / "demo-cli" / "node_modules" / "@scope" / "util", "@scope/util", "0.1.0")
        package_json(npm / "demo-cli" / "node_modules" / "@scope" / "util" / "node_modules" / "deep", "deep", "2.0.0")
        if hasattr(os, "symlink"):
            # A loop must not make the walk run forever.
            os.symlink(str(npm / "demo-cli" / "node_modules"), str(npm / "demo-cli" / "node_modules" / "left-pad" / "node_modules"))
        pnpm = home / "Library" / "pnpm" / "global" / "v11" / "abc123"
        write(pnpm / "package.json", json.dumps({"dependencies": {"demo-deploy": "^2.0.0"}}))
        write(pnpm / "pnpm-lock.yaml", PNPM_LOCK)
        site = home / "Library" / "Application Support" / "pipx" / "venvs" / "demo-tool" / "lib" / "python3.12" / "site-packages"
        write(site / "demo_tool-0.5.0.dist-info" / "METADATA", "Metadata-Version: 2.1\nName: demo_tool\nVersion: 0.5.0\n\nName: not-a-header\n")
        write(site / "requests-2.0.0.dist-info" / "METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.0.0\n")
        write(home / ".cargo" / ".crates2.json", json.dumps({"installs": {
            "demo-grep 1.2.0 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["demo-grep"]},
            "sparse-tool 0.3.0 (sparse+https://index.crates.io/)": {"bins": ["sparse-tool"]},
            "local-tool 0.1.0 (path+file:///work/local-tool)": {"bins": ["local-tool"]},
        }}))
        extensions = home / ".vscode" / "extensions"
        write(extensions / "extensions.json", json.dumps([
            {"identifier": {"id": "good.theme"}, "version": "1.0.0", "relativeLocation": "good.theme-1.0.0", "metadata": {"source": "gallery"}},
            {"identifier": {"id": "Side.Loaded"}, "version": "0.0.1", "relativeLocation": "side.loaded-0.0.1", "metadata": {"source": "vsix"}},
            {"identifier": {"id": "bad.stealer"}, "version": "9.9.9", "relativeLocation": "bad.stealer-9.9.9", "metadata": {"source": "gallery"}},
            {"identifier": {"id": "good.theme"}, "version": "0.9.0", "relativeLocation": "good.theme-0.9.0", "metadata": {"source": "gallery"}},
        ]))
        write(extensions / ".obsolete", json.dumps({"good.theme-0.9.0": True}))
        brew = self.brew = home / "brew"
        receipt = lambda tap, when: json.dumps({"time": when, "installed_on_request": True, "source": {"tap": tap}})
        write(brew / "Cellar" / "demo-lib" / "1.0" / "INSTALL_RECEIPT.json", receipt("homebrew/core", 100))
        write(brew / "Cellar" / "demo-lib" / "1.1" / "INSTALL_RECEIPT.json", receipt("homebrew/core", 200))
        write(brew / "Cellar" / "tapped" / "2.0" / "INSTALL_RECEIPT.json", receipt("someone/tools", 100))
        write(brew / "Cellar" / "local-file" / "0.1" / "INSTALL_RECEIPT.json", receipt(None, 100))
        (brew / "Cellar" / "no-receipt" / "3.0").mkdir(parents=True)
        write(brew / "Caskroom" / "demo-app" / ".metadata" / "INSTALL_RECEIPT.json", json.dumps({"source": {"tap": "homebrew/cask", "version": "4.2"}}))
        (brew / "Caskroom" / "demo-app" / "4.2").mkdir()
        write(brew / "Caskroom" / "odd-app" / ".metadata" / "INSTALL_RECEIPT.json", json.dumps({"source": {"tap": "someone/casks", "version": "1.0"}}))

    def close(self):
        self.directory.cleanup()


class InventoryMetadataTests(unittest.TestCase):
    def test_pipx_metadata_stops_at_header_boundary_with_lf_or_crlf(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = root / "demo-tool" / "lib" / "python3.12" / "site-packages"
            metadata = site / "demo_tool-0.5.0.dist-info" / "METADATA"
            metadata.parent.mkdir(parents=True)
            for newline in (b"\n", b"\r\n"):
                with self.subTest(newline=newline):
                    metadata.write_bytes(newline.join([
                        b"Metadata-Version: 2.1", b"Name: demo_tool", b"Version: 0.5.0", b"",
                        b"Name: not-a-header", b"Version: 999.0", b"",
                    ]))
                    tools = inventory._pipx_tools(root)
                    self.assertEqual([(tool.name, tool.version) for tool in tools], [("demo-tool", "0.5.0")])
                    self.assertEqual([(p.name, p.version) for p in tools[0].packages], [("demo-tool", "0.5.0")])


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeHome()
        self.home = self.fake.home

    def tearDown(self):
        self.fake.close()

    def collect(self):
        return inventory.collect(inventory.discover(self.home, env={}, system_paths=False))

    def test_discovers_and_reads_metadata(self):
        found = {(source.kind, tool.name, tool.version): sorted((p.name, p.version) for p in tool.packages) for source, tools in self.collect() for tool in tools}
        self.assertEqual(found[("npm", "demo-cli", "1.0.0")], [("@scope/util", "0.1.0"), ("deep", "2.0.0"), ("demo-cli", "1.0.0"), ("left-pad", "1.3.0")])
        self.assertEqual(found[("pnpm", "demo-deploy", "2.0.0")], [("demo-deploy", "2.0.0"), ("undici", "5.28.4")])
        self.assertEqual(found[("pipx", "demo-tool", "0.5.0")], [("demo-tool", "0.5.0"), ("requests", "2.0.0")])
        self.assertEqual(found[("cargo", "demo-grep", "1.2.0")], [("demo-grep", "1.2.0")])
        self.assertEqual(found[("cargo", "sparse-tool", "0.3.0")], [("sparse-tool", "0.3.0")])
        self.assertEqual(found[("cargo", "local-tool", "0.1.0")], [])  # not a crates.io release
        extensions = sorted((name, version) for kind, name, version in found if kind == "extensions")
        self.assertEqual(extensions, [("bad.stealer", "9.9.9"), ("good.theme", "1.0.0"), ("side.loaded", "0.0.1")])

    def test_findings_and_verdict(self):
        fake = FakeOSV({("npm", "undici", "5.28.4"): ["GHSA-aaaa-bbbb-cccc"], ("crates.io", "demo-grep", "1.2.0"): ["RUSTSEC-2026-0001"], ("PyPI", "requests", "2.0.0"): ["PYSEC-2026-1"]},
                       {"GHSA-aaaa-bbbb-cccc": record("GHSA-aaaa-bbbb-cccc", "undici", database_specific={"severity": "HIGH"}),
                        "PYSEC-2026-1": record("PYSEC-2026-1", "requests", "PyPI"),
                        "RUSTSEC-2026-0001": record("RUSTSEC-2026-0001", "demo-grep", "crates.io")})
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = inventory.run(home=self.home, env={}, system_paths=False, client=osv.Client(fetch=fake), fetch_marketplace=lambda url: {"malicious": ["Bad.Stealer"]})
        text = out.getvalue()
        self.assertEqual(code, 3)
        self.assertIn("DANGER", text)
        self.assertIn("[DANGER] bad.stealer 9.9.9 (VS Code extensions)", text)
        self.assertIn("[REVIEW] side.loaded 0.0.1 (VS Code extensions)", text)
        self.assertIn("-> pnpm add -g demo-deploy@latest", text)
        self.assertIn("-> pipx upgrade demo-tool", text)
        self.assertIn("-> cargo install --locked demo-grep", text)
        self.assertNotIn(str(self.home), text)  # paths under home are shown as ~
        self.assertIn(os.path.join("~", "Library", "pnpm", "global", "v11", "abc123"), text)

    def test_offline_makes_no_requests(self):
        def refuse(*_args):
            raise AssertionError("network used")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = inventory.run(offline=True, home=self.home, env={}, system_paths=False, client=osv.Client(fetch=refuse), fetch_marketplace=refuse)
        self.assertEqual(code, 1)  # the .vsix extension needs no lookup
        self.assertIn("offline", out.getvalue())
        self.assertIn("side.loaded", out.getvalue())

    def test_json_report(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            inventory.run(output_format="json", offline=True, home=self.home, env={}, system_paths=False)
        data = json.loads(out.getvalue())
        self.assertEqual(data["verdict"], "review")
        self.assertEqual({source["kind"] for source in data["sources"]}, {"npm", "pnpm", "pipx", "cargo", "extensions"})

    def test_projects(self):
        work = self.home / "work"
        lock = {"lockfileVersion": 3, "packages": {"": {"name": "app-a"}, "node_modules/lodash": {"version": "4.17.15"}}}
        write(work / "app-a" / "package-lock.json", json.dumps(lock))
        write(work / "app-a" / "node_modules" / "x" / "package-lock.json", json.dumps(lock).replace("4.17.15", "1.0.0"))  # not read
        write(work / "app-b" / "README.md", "no lockfile\n")
        write(work / ".hidden" / "package-lock.json", json.dumps(lock))
        fake = FakeOSV({("npm", "lodash", "4.17.15"): ["GHSA-aaaa-bbbb-cccc"]}, {"GHSA-aaaa-bbbb-cccc": record("GHSA-aaaa-bbbb-cccc", "lodash", database_specific={"severity": "HIGH"})})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = inventory.run(home=self.home, env={}, system_paths=False, projects=[work], client=osv.Client(fetch=fake), fetch_marketplace=lambda url: {"malicious": []})
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("projects ({}): 1 with lockfiles, 1 package version(s)".format(os.path.join("~", "work")), text)
        self.assertIn("[REVIEW] app-a (project): 1 advisory(ies) in 1 package version(s) (1 high)", text)
        self.assertIn("-> lodash 4.17.15 (1 high): upgrade to 9.9.9 or later", text)
        self.assertNotIn("app-b", text)
        # A folder with a lockfile at its top is one project.
        tools = inventory._project_tools(work / "app-a")
        self.assertEqual([(tool.name, len(tool.packages)) for tool in tools], [("app-a", 1)])

    def test_projects_must_be_a_directory(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(inventory.run(home=self.home, env={}, system_paths=False, offline=True, projects=[self.home / "missing"]), 2)

    def test_html_report_is_inert_and_hides_the_home_path(self):
        write(self.home / ".vscode" / "extensions" / "extensions.json", json.dumps([
            {"identifier": {"id": "evil.<script>alert(1)</script>"}, "version": "1.0.0", "relativeLocation": "x", "metadata": {"source": "vsix"}}]))
        fake = FakeOSV({("npm", "undici", "5.28.4"): ["GHSA-aaaa-bbbb-cccc"]}, {"GHSA-aaaa-bbbb-cccc": record("GHSA-aaaa-bbbb-cccc", "undici", database_specific={"severity": "HIGH"})})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = inventory.run(output_format="html", home=self.home, env={}, system_paths=False, client=osv.Client(fetch=fake), fetch_marketplace=lambda url: {"malicious": []})
        page = out.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn("<script", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src &#x27;none&#x27;", page)
        self.assertNotIn(str(self.home), page)
        self.assertIn('href="https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"', page)
        self.assertIn("pnpm add -g demo-deploy@latest", page)

    def sarif(self):
        fake = FakeOSV({("npm", "undici", "5.28.4"): ["GHSA-aaaa-bbbb-cccc"]}, {"GHSA-aaaa-bbbb-cccc": record("GHSA-aaaa-bbbb-cccc", "undici", database_specific={"severity": "HIGH"})})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = inventory.run(output_format="sarif", home=self.home, env={}, system_paths=False, client=osv.Client(fetch=fake),
                                 fetch_marketplace=lambda url: {"malicious": ["Bad.Stealer"]})
        return code, out.getvalue()

    def test_sarif_report_points_at_files_without_the_user_name(self):
        code, text = self.sarif()
        self.assertEqual(code, 3)  # same exit codes as the other formats
        self.assertNotIn(str(self.home), text)
        run = json.loads(text)["runs"][0]
        self.assertEqual(json.loads(text)["version"], "2.1.0")
        self.assertIn("HOME", run["originalUriBaseIds"])
        self.assertNotIn("uri", run["originalUriBaseIds"]["HOME"])
        results = {result["ruleId"]: result for result in run["results"]}
        self.assertLessEqual({"EXT001", "EXT002", "VULN001"}, set(results))
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        for result in run["results"]:
            artifact = result["locations"][0]["physicalLocation"]["artifactLocation"]
            self.assertEqual(artifact["uriBaseId"], "HOME")
            self.assertFalse(artifact["uri"].startswith(("/", "file:")))
            self.assertEqual(rule_ids[result["ruleIndex"]], result["ruleId"])
            self.assertTrue(result["partialFingerprints"]["aeppo/v1"])
        # A folder (the extension, the pnpm install) has no line region and ends in a slash.
        extension = results["EXT001"]["locations"][0]["physicalLocation"]
        self.assertEqual(extension["artifactLocation"]["uri"], ".vscode/extensions/bad.stealer-9.9.9/")
        self.assertNotIn("region", extension)
        # The vulnerable package names the tool it belongs to.
        self.assertIn("pnpm global demo-deploy", results["VULN001"]["message"]["text"])

    def test_sarif_paths_outside_home_are_absolute_file_uris(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory).resolve() / "brew"
            write(prefix / "Cellar" / "tapped" / "2.0" / "INSTALL_RECEIPT.json", json.dumps({"time": 1, "installed_on_request": True, "source": {"tap": "someone/tools"}}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                inventory.run(output_format="sarif", offline=True, home=self.home, env={"HOMEBREW_PREFIX": str(prefix)}, system_paths=False)
            results = [r for r in json.loads(out.getvalue())["runs"][0]["results"] if r["ruleId"] == "BREW001"]
            self.assertEqual(len(results), 1)
            artifact = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]
            self.assertNotIn("uriBaseId", artifact)
            self.assertEqual(artifact["uri"], (prefix / "Cellar" / "tapped" / "2.0").as_uri() + "/")

    def test_sarif_fingerprints_are_stable(self):
        first = [result["partialFingerprints"] for result in json.loads(self.sarif()[1])["runs"][0]["results"]]
        second = [result["partialFingerprints"] for result in json.loads(self.sarif()[1])["runs"][0]["results"]]
        self.assertEqual(first, second)
        self.assertEqual(len({item["aeppo/v1"] for item in first}), len(first))

    def test_homebrew(self):
        env = {"HOMEBREW_PREFIX": str(self.home / "brew")}
        tools = {(source.kind, tool.name): tool for source, items in inventory.collect(inventory.discover(self.home, env=env, system_paths=False)) for tool in items}
        self.assertEqual(tools[("brew", "demo-lib")].version, "1.1")  # the newest install, not 1.0
        self.assertEqual(tools[("cask", "demo-app")].version, "4.2")
        self.assertEqual(tools[("brew", "no-receipt")].version, "3.0")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = inventory.run(offline=True, home=self.home, env=env, system_paths=False)
        text = out.getvalue()
        self.assertEqual(code, 1)  # BREW001 is low; the .vsix extension sets the verdict
        self.assertIn("Homebrew formulae ({}): 4 installed\n".format(os.path.join("~", "brew", "Cellar")), text)
        self.assertIn("Homebrew casks ({}): 2 installed\n".format(os.path.join("~", "brew", "Caskroom")), text)
        self.assertIn("[low] tapped 2.0 (Homebrew formulae): Homebrew tapped 2.0 was installed from the third-party tap someone/tools.", text)
        self.assertIn("[low] local-file 0.1 (Homebrew formulae): Homebrew local-file 0.1 was installed from a local or unknown formula file, not a tap.", text)
        self.assertIn("[low] odd-app 1.0 (Homebrew casks)", text)
        for official in ("demo-lib", "demo-app", "no-receipt"):
            self.assertNotIn("] {} ".format(official), text)
        self.assertNotIn("brew upgrade", text)

    def test_homebrew_npm_upgrades_with_brew(self):
        # These are POSIX install locations even when the test host is Windows.
        source = inventory.Source("npm", "npm global", PurePosixPath("/opt/homebrew/lib/node_modules"))
        tool = inventory.Tool("npm", "npm", "11.0.0", source.root / "npm", [], {})
        self.assertEqual(inventory.upgrade_command(source, tool), "brew upgrade node")
        self.assertEqual(inventory.upgrade_command(source._replace(root=PurePosixPath("/x/lib/node_modules")), tool), "npm install -g --prefix /x npm@latest")

    def test_npm_upgrade_names_the_prefix(self):
        root = self.home / ".nvm" / "versions" / "node" / "v24.0.0" / "lib" / "node_modules"
        source = inventory.Source("npm", "npm global", root)
        tool = inventory.Tool("npm", "eslint", "10.0.0", root / "eslint", [], {})
        expected_prefix = os.path.join("~", ".nvm", "versions", "node", "v24.0.0")
        self.assertEqual(inventory.upgrade_command(source, tool, self.home), "npm install -g --prefix {} eslint@latest".format(expected_prefix))
        self.assertEqual(inventory.upgrade_command(source._replace(root=PurePosixPath("/opt/homebrew/lib/node_modules")), tool), "npm install -g --prefix /opt/homebrew eslint@latest")
        windows = source._replace(root=PureWindowsPath("C:/Users/Developer/AppData/Roaming/npm/node_modules"))
        self.assertEqual(inventory.upgrade_command(windows, tool), "npm install -g --prefix C:\\Users\\Developer\\AppData\\Roaming\\npm eslint@latest")

    def test_pnpm_hash_links_are_read_once(self):
        root = self.home / "Library" / "pnpm" / "global" / "v11"
        if hasattr(os, "symlink"):
            # Link names sort before and after the real folder; it must be read exactly once.
            os.symlink("abc123", str(root / ("0" * 64)))
            os.symlink("abc123", str(root / ("f" * 64)))
        tools = inventory._pnpm_tools(root)
        self.assertEqual([(tool.name, tool.location.name) for tool in tools], [("demo-deploy", "abc123")])

    def test_html_report_when_clear(self):
        with tempfile.TemporaryDirectory() as empty:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = inventory.run(output_format="html", offline=True, home=empty, env={}, system_paths=False)
        self.assertEqual(code, 0)
        self.assertIn("<strong>NO KNOWN ISSUES</strong>in the installed versions", out.getvalue())

    def test_empty_home(self):
        with tempfile.TemporaryDirectory() as empty:
            sources = inventory.discover(empty, env={}, system_paths=False)
        self.assertEqual(sources, [])


if __name__ == "__main__":
    unittest.main()
