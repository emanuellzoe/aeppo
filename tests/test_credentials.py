"""Credentials on disk: fake files in a temporary home. No value may appear in any report.

Token-shaped strings and key headers are assembled at run time so this file is not itself a finding.
"""
import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from aeppo import credentials, inventory

VALUE = "fake-secret-VALUE-0123456789abcdef"
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
BEGIN, END = "-----" + "BEGIN", "-----" + "END"


def write(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(str(path), mode)


def openssh_key(cipher):
    def string(data):
        return len(data).to_bytes(4, "big") + data
    raw = b"openssh-key-v1\0" + string(cipher) + string(b"none" if cipher == b"none" else b"bcrypt") + string(b"") + (1).to_bytes(4, "big") + b"\0" * 64
    body = base64.b64encode(raw).decode()
    return "{} OPENSSH PRIVATE KEY-----\n{}\n{} OPENSSH PRIVATE KEY-----\n".format(BEGIN, body, END)


class KeyTests(unittest.TestCase):
    def test_ssh_key_encryption(self):
        self.assertFalse(credentials.ssh_key_encrypted(openssh_key(b"none")))
        self.assertTrue(credentials.ssh_key_encrypted(openssh_key(b"aes256-ctr")))
        self.assertFalse(credentials.ssh_key_encrypted("{} RSA PRIVATE KEY-----\nAAAA\n".format(BEGIN)))
        self.assertTrue(credentials.ssh_key_encrypted("{} RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n".format(BEGIN)))
        self.assertTrue(credentials.ssh_key_encrypted("{} ENCRYPTED PRIVATE KEY-----\nAAAA\n".format(BEGIN)))
        self.assertIsNone(credentials.ssh_key_encrypted("ssh-ed25519 AAAA user@host\n"))

    def test_known_token(self):
        self.assertEqual(credentials.known_token("export GITHUB_TOKEN=" + GITHUB_TOKEN), "GitHub token")
        self.assertIsNone(credentials.known_token("export GITHUB_TOKEN=" + "gh" + "p_" + "x" * 36))  # placeholder
        self.assertIsNone(credentials.known_token("export PATH=$HOME/bin:$PATH"))


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.home = Path(self.directory.name)
        home = self.home
        write(home / ".ssh" / "id_ed25519", openssh_key(b"none"))
        write(home / ".ssh" / "id_work", openssh_key(b"aes256-ctr"))
        write(home / ".ssh" / "id_ed25519.pub", "ssh-ed25519 AAAA demo\n", 0o644)
        write(home / ".ssh" / "known_hosts", "example.invalid ssh-ed25519 AAAA\n", 0o644)
        write(home / ".ssh" / "config", "Host *\n  IdentityFile ~/.ssh/id_ed25519\n", 0o644)
        for network, names in (("testnet", ["a.testnet", "b.testnet"]), ("mainnet", ["c.near"])):
            for name in names:
                write(home / ".near-credentials" / network / (name + ".json"), json.dumps({"account_id": name, "private_key": "ed25519:" + VALUE}), 0o644)
        write(home / ".config" / "solana" / "id.json", json.dumps(list(range(64))))
        write(home / ".npmrc", "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken={}\n//npm.example.invalid/:_authToken=${{NPM_TOKEN}}\n".format(VALUE), 0o644)
        write(home / ".aws" / "credentials", "[default]\naws_access_key_id = x\naws_secret_access_key = {}\n[work]\naws_secret_access_key = {}\n".format(VALUE, VALUE))
        write(home / ".git-credentials", "https://user:{}@github.com\n".format(VALUE))
        write(home / ".docker" / "config.json", json.dumps({"auths": {"registry.example.invalid": {"auth": VALUE}, "ghcr.io": {}}}), 0o644)
        write(home / ".config" / "gh" / "hosts.yml", "github.com:\n    user: demo\n    git_protocol: https\n")
        write(home / ".zshrc", 'export NVM_DIR="$HOME/.nvm"\nexport GITHUB_TOKEN={}\nexport DEMO_API_KEY="{}"\nexport FROM_ENV_TOKEN="$OTHER_TOKEN"\n# export OLD_TOKEN={}\n'.format(GITHUB_TOKEN, VALUE, VALUE), 0o644)

    def tearDown(self):
        self.directory.cleanup()

    def scan(self):
        return {item.name: sorted(note[0] for note in item.notes) for item in credentials.scan(self.home, {}, lambda path: str(path).replace(str(self.home), "~"))}

    def test_finds_kinds_and_counts(self):
        found = self.scan()
        self.assertEqual(found["SSH key id_ed25519 (no passphrase)"], ["CRED002"])
        self.assertEqual(found["SSH key id_work"], [])
        self.assertNotIn("SSH key id_ed25519.pub", found)
        self.assertEqual(found["NEAR keys (mainnet, 1)"], ["CRED002", "CRED003"])
        self.assertEqual(found["NEAR keys (testnet, 2)"], ["CRED001", "CRED003"])
        self.assertEqual(found["Solana keypairs (1)"], ["CRED002"])
        self.assertEqual(found["npm token(s) (.npmrc)"], ["CRED001", "CRED003"])
        self.assertEqual(found["AWS secret key(s) (credentials)"], ["CRED001"])
        self.assertEqual(found["git password(s) or token(s) (.git-credentials)"], ["CRED001"])
        self.assertEqual(found["Docker registry login(s) (config.json)"], ["CRED001", "CRED003"])
        self.assertNotIn("GitHub CLI token(s) (hosts.yml)", found)  # the token is in the keychain
        self.assertEqual(found["secrets in .zshrc"], ["CRED001", "CRED004"])

    def test_messages_name_places_not_values(self):
        items = credentials.scan(self.home, {}, lambda path: str(path).replace(str(self.home), "~"))
        text = "\n".join(note[1] for item in items for note in item.notes)
        self.assertNotIn(VALUE, text)
        self.assertNotIn(GITHUB_TOKEN, text)
        self.assertIn("1 npm token(s) stored in plain text in ~/.npmrc (registry.npmjs.org).", text)
        self.assertIn("2 AWS secret key(s) stored in plain text in ~/.aws/credentials (default, work).", text)
        self.assertIn("1 git password(s) or token(s) stored in plain text in ~/.git-credentials (github.com).", text)
        self.assertIn(".zshrc line 2 holds a GitHub token in plain text.", text)
        self.assertIn(".zshrc line 3 sets DEMO_API_KEY to a value written in the file.", text)
        self.assertIn("2 NEAR testnet private key file(s) can be read by other users of this machine (2 files in ~/.near-credentials/testnet)", text)

    def test_env_files(self):
        project = self.home / "work" / "app"
        write(project / ".env", "DATABASE_URL=postgres://localhost/app\nSTRIPE_SECRET_KEY={}\nGITHUB_TOKEN={}\nEMPTY_TOKEN=\nREF_TOKEN=${{CI_TOKEN}}\n".format(VALUE, GITHUB_TOKEN))
        write(project / ".env.example", "STRIPE_SECRET_KEY={}\n".format(VALUE))
        items = credentials.env_files(project, str)
        self.assertEqual([item.name for item in items], [".env in app"])
        self.assertIn("2 secret-looking value(s)", items[0].notes[0][1])
        self.assertIn("STRIPE_SECRET_KEY, GITHUB_TOKEN (1 of a known token format)", items[0].notes[0][1])
        self.assertNotIn(VALUE, items[0].notes[0][1])

    def test_inventory_reports_and_hides_values(self):
        write(self.home / "work" / "app" / ".env", "STRIPE_SECRET_KEY={}\n".format(VALUE))
        for output_format in ("text", "json", "html"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = inventory.run(output_format=output_format, offline=True, home=self.home, env={}, system_paths=False, projects=[self.home / "work"])
            text = out.getvalue()
            self.assertEqual(code, 1)
            self.assertNotIn(VALUE, text)
            self.assertNotIn(GITHUB_TOKEN, text)
            self.assertNotIn(str(self.home), text)
            self.assertIn("CRED002" if output_format != "text" else "has no passphrase", text)
        self.assertIn("project .env files (~/work/app): 1 with secrets", self.text_report())

    def text_report(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            inventory.run(offline=True, home=self.home, env={}, system_paths=False, projects=[self.home / "work"])
        return out.getvalue()

    def test_environment_paths_are_used(self):
        aws = self.home / "elsewhere" / "aws-credentials"
        write(aws, "[ci]\naws_secret_access_key = {}\n".format(VALUE))
        found = {item.name for item in credentials.scan(self.home, {"AWS_SHARED_CREDENTIALS_FILE": str(aws)})}
        self.assertIn("AWS secret key(s) (aws-credentials)", found)


if __name__ == "__main__":
    unittest.main()
