#!/usr/bin/env python3
"""Check packaging preflight and failed builds without root access."""
import hashlib
import os
import tarfile
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PackageReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sgate-package-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name) / "source with spaces"
        (self.root / "package").mkdir(parents=True)
        (self.root / "internal/buildinfo").mkdir(parents=True)
        (self.root / "internal/buildinfo/version.go").write_text('const Version = "1.2.3"\n')
        self.script = self.root / "package/package-release.sh"
        shutil.copy2(ROOT / "package/package-release.sh", self.script)
        self.bin = pathlib.Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        self.output = pathlib.Path(self.tmp.name) / "output with spaces"
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"])
        self.env.pop("SUDO_USER", None)
        self.env.pop("SGATE_MESH_CA_DIR", None)
        self.env.pop("SGATE_ALLOW_PRIVATE_CA", None)

    def command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    def run_package(self):
        return subprocess.run(
            ["sh", str(self.script), "ubuntu", "amd64", str(self.output)],
            env=self.env, capture_output=True, text=True,
        )

    def test_private_authority_always_rejected(self):
        self.env.update(SGATE_MESH_CA_DIR=str(self.root), SGATE_ALLOW_PRIVATE_CA="yes")
        result = self.run_package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Private CA packaging", result.stderr)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(os.getenv("SGATE_TEST_RELEASE") == "1", "requires Go cross builds")
    def test_release_matrix(self):
        for platform in ("ubuntu", "macos"):
            for arch in ("amd64", "arm64"):
                with self.subTest(platform=platform, arch=arch):
                    subprocess.run([str(ROOT / "package/package-release.sh"), platform, arch,
                                    str(self.output)], check=True, env=self.env)
                    archive, = self.output.glob(f"sgate-*-{platform}-{arch}.tar.gz")
                    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                    self.assertEqual(pathlib.Path(str(archive) + ".sha256").read_text().split(),
                                     [digest, archive.name])
                    with tarfile.open(archive) as tar:
                        for member in tar:
                            self.assertTrue(member.isfile() or member.isdir())
                            self.assertNotRegex(member.name, r"(?i)\.(key|pem|token|p12|pfx)$")
                            if member.isfile():
                                self.assertFalse(b"-----BEGIN PRIVATE " + b"KEY-----" in
                                                 tar.extractfile(member).read(), member.name)
                    dest = self.output / f"extracted-{platform}-{arch}"
                    dest.mkdir()
                    subprocess.run(["tar", "-xzf", str(archive), "-C", str(dest)], check=True)
                    subprocess.run(["go", "run", "./tools/check-package", str(dest)], cwd=ROOT, check=True)
                    package, = dest.iterdir()
                    prefix = dest / "install path"
                    install = [str(package / "install.sh"), "all"]
                    env = dict(self.env, PREFIX=str(prefix), DESTDIR="")
                    subprocess.run(install, env=env, check=True)
                    keys = [prefix / "conf" / k for k in ("sgate.key", "tls-key.pem", "mesh-default/server-a.key")]
                    before = [k.read_bytes() for k in keys]
                    subprocess.run(install, env=env, check=True)
                    self.assertTrue(all(before) and before == [k.read_bytes() for k in keys])

    def test_old_go_fails_before_creating_output(self):
        self.command("go", "echo 'go version go1.18.1 linux/amd64'")
        self.env["GO"] = str(self.bin / "go")
        result = self.run_package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Go 1.24 or later is required", result.stderr)
        self.assertFalse(self.output.exists())

    def test_missing_go_fails_before_creating_output(self):
        self.env["GO"] = str(self.bin / "missing-go")
        result = self.run_package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Go was not found", result.stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_output_directory(self):
        self.command("go", "echo 'go version go1.26.11 linux/amd64'")
        self.env["GO"] = str(self.bin / "go")
        self.output.write_text("existing file")
        result = self.run_package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Output directory is not writable", result.stderr)
        self.assertEqual(self.output.read_text(), "existing file")

    def test_failed_build_preserves_existing_release(self):
        self.command("go", "echo 'go version go1.26.11 linux/amd64'")
        self.env["GO"] = str(self.bin / "go")
        self.command("git", "exit 0")
        self.command("make", "exit 9")
        self.output.mkdir()
        archive = self.output / "sgate-1.2.3-ubuntu-amd64.tar.gz"
        archive.write_text("previous release")
        result = self.run_package()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(archive.read_text(), "previous release")
        self.assertFalse(pathlib.Path(str(archive) + ".sha256").exists())
        self.assertFalse(list(self.output.glob(".sgate-package.*")))

    def test_installer_help_without_installation_files(self):
        installer = self.root / "install.sh"
        shutil.copy2(ROOT / "package/install.sh", installer)
        # There are no binaries or installation scripts in this fixture.
        # Help must work without touching even an invalid installation target.
        env = dict(self.env, PREFIX="relative/path", DESTDIR="relative/staging")
        for option in ("--help", "-h"):
            with self.subTest(option=option):
                result = subprocess.run(["sh", str(installer), option],
                                        env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                for word in ("all", "client", "server", "PREFIX", "DESTDIR", "/opt/soft/sgate"):
                    self.assertIn(word, result.stdout)
                self.assertEqual(result.stderr, "")

    def test_installer_rejects_extra_arguments(self):
        result = subprocess.run(["sh", str(ROOT / "package/install.sh"), "client", "server"],
                                env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("用法", result.stderr)


if __name__ == "__main__":
    unittest.main()
