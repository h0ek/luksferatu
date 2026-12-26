import contextlib
import errno
import importlib.util
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("native_install", ROOT / "packaging/native/install-files.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


@unittest.skipIf(os.geteuid() == 0, "Installer tests require a regular user")
class NativeInstallTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix=".luksferatu-install-test-", dir=ROOT)
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.home = self.root / "Home with spaces ż"
        self.data = self.home / "Data directory"
        self.config = self.home / "Config directory"
        self.bundle = self.root / "release archive"
        self.home.mkdir(mode=0o700)
        self.bundle.mkdir(mode=0o700)
        shutil.copy(ROOT / "data" / installer.ENTRY, self.bundle)
        shutil.copy(ROOT / "data" / installer.ICON, self.bundle)
        shutil.copy(shutil.which("sleep"), self.bundle / "luksferatu")
        self.exec = self.home / ".local/bin/luksferatu"
        self.desktop = self.data / "applications" / installer.ENTRY
        self.icon = self.data / "icons/hicolor/scalable/apps" / installer.ICON
        self.receipt = self.home / ".local/state" / installer.RECEIPT
        self.autostart = self.config / "autostart" / installer.ENTRY
        self.enterContext(patch.dict(os.environ, {
            "HOME": str(self.home), "XDG_DATA_HOME": str(self.data), "XDG_CONFIG_HOME": str(self.config),
        }))
        self.enterContext(patch.object(installer, "check_dependencies"))
        self.enterContext(patch.object(installer, "check_executable"))
        if os.stat("/").st_uid == 65534:
            ancestors = {
                (info.st_dev, info.st_ino)
                for path in ROOT.parents
                if (info := path.stat()).st_uid == 65534 and not info.st_mode & 0o022
            }
            fstat = os.fstat

            def sandbox_fstat(fd):
                info = fstat(fd)
                if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) in ancestors:
                    fields = list(info)
                    fields[4] = 0
                    return os.stat_result(fields)
                return info

            self.enterContext(patch.object(installer.os, "fstat", side_effect=sandbox_fstat))

    def run_installer(self, operation):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            installer.manage(operation, self.bundle, self.home)

    def write_autostart(self, managed, executable):
        self.autostart.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.autostart.write_text(
            f'[Desktop Entry]\nType=Application\nName=Luksferatu\n'
            f'Exec={installer.desktop_exec(executable)} --autostart\n'
            f'X-Luksferatu-Managed={str(managed).lower()}\n'
        )

    def test_install_upgrade_uninstall_and_preserve_user_data(self):
        self.run_installer("install")
        self.assertEqual(self.exec.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)
        self.assertIn(f'Exec="{self.exec}"\n', self.desktop.read_text())
        self.assertEqual(self.icon.read_bytes(), (ROOT / "data" / installer.ICON).read_bytes())
        validator = shutil.which("desktop-file-validate")
        if validator:
            subprocess.run([validator, self.desktop], check=True, stdout=subprocess.DEVNULL)
        first = self.exec.stat().st_ino
        self.run_installer("install")
        self.assertEqual(first, self.exec.stat().st_ino)
        shutil.copy(shutil.which("true"), self.bundle / "luksferatu")
        self.run_installer("install")
        self.assertNotEqual(first, self.exec.stat().st_ino)
        self.assertEqual(self.exec.read_bytes(), (self.bundle / "luksferatu").read_bytes())

        self.write_autostart(True, self.exec)
        user_data = {
            self.home / "container.luks": b"disposable container",
            self.config / "luksferatu/config.json": b'{"profiles":[]}',
            self.home / "keyfile": b"disposable key",
            self.home / "backup": b"disposable backup",
        }
        for path, data in user_data.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        os.environ["XDG_DATA_HOME"] = str(self.home / "Other data")
        self.run_installer("uninstall")
        self.run_installer("uninstall")
        for path in (self.exec, self.desktop, self.icon, self.receipt, self.autostart):
            self.assertFalse(path.exists(), path)
        for path, data in user_data.items():
            self.assertEqual(path.read_bytes(), data)

    def test_refuses_install_and_uninstall_while_running(self):
        self.run_installer("install")
        process = subprocess.Popen([self.exec, "60"])
        try:
            for operation in ("install", "uninstall"):
                with self.assertRaisesRegex(ValueError, "Luksferatu is running"):
                    self.run_installer(operation)
                self.assertTrue(self.desktop.is_file())
                self.assertTrue(self.icon.is_file())
                self.assertIsNone(process.poll())
        finally:
            process.terminate()
            process.wait(timeout=10)
        self.run_installer("uninstall")

    def test_refuses_unrelated_files_symlinks_and_unsafe_directories(self):
        self.exec.parent.mkdir(parents=True, mode=0o700)
        self.exec.write_text("unrelated file")
        with self.assertRaisesRegex(ValueError, "Refusing to replace"):
            self.run_installer("install")
        self.assertEqual(self.exec.read_text(), "unrelated file")
        self.exec.unlink()
        target = self.home / "unrelated"
        target.write_text("keep this")
        self.exec.symlink_to(target)
        with self.assertRaises(OSError) as caught:
            self.run_installer("install")
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        self.assertEqual(target.read_text(), "keep this")
        self.exec.unlink()
        self.exec.parent.chmod(0o772)
        try:
            with self.assertRaisesRegex(ValueError, "Unsafe destination directory"):
                self.run_installer("install")
        finally:
            self.exec.parent.chmod(0o700)

    def test_preserves_unmanaged_or_different_autostart(self):
        for managed, target in ((False, self.exec), (True, self.home / "Another executable")):
            with self.subTest(managed=managed):
                self.run_installer("install")
                self.write_autostart(managed, target)
                original = self.autostart.read_bytes()
                self.run_installer("uninstall")
                self.assertEqual(self.autostart.read_bytes(), original)

    def test_install_can_retry_after_interrupted_publication(self):
        self.run_installer("install")
        original = self.desktop.read_bytes()
        template = self.bundle / installer.ENTRY
        template.write_text(template.read_text().replace("Name=Luksferatu", "Name=Luksferatu test"))
        rename = os.replace

        def interrupted(src, dst, **kwargs):
            if dst == installer.ENTRY:
                raise OSError(errno.EIO, "simulated publication failure")
            return rename(src, dst, **kwargs)

        with patch.object(installer.os, "replace", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "simulated publication failure"):
                self.run_installer("install")
        self.assertEqual(self.desktop.read_bytes(), original)
        self.run_installer("install")
        self.assertIn("Name=Luksferatu test\n", self.desktop.read_text())
        with self.icon.open("ab") as stream:
            stream.write(b"changed by user")
        with self.assertRaisesRegex(ValueError, "Refusing to remove"):
            self.run_installer("uninstall")
        self.assertTrue(self.exec.is_file())


if __name__ == "__main__":
    unittest.main()
