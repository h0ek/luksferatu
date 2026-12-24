import argparse
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "collect_licenses", Path(__file__).with_name("collect-licenses.py")
)
licensing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(licensing)


class LicensingTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.appdir = self.root / "AppDir"
        self.appdir.mkdir()
        self.runtime = self.root / "runtime"
        self.runtime.write_bytes(b"fixture runtime")
        self.addCleanup(licensing.digest.cache_clear)
        self.bundle = self.root / "runtime-source.tar.gz"
        self.notices = self.appdir / licensing.LICENSE_PATH
        self.archive = self.root / "sources.tar.gz"

    def install_icon(self):
        icon = self.appdir / licensing.APP_ICON
        icon.parent.mkdir(parents=True)
        icon.write_bytes(b"<svg/>")
        return icon

    def runtime_bundle(self, pin=None):
        inputs = self.root / "packaging/runtime" / (pin or licensing.digest(self.runtime))
        (inputs / "licenses").mkdir(parents=True, exist_ok=True)
        (inputs / "licenses/LICENSE").write_bytes(b"fixture license")
        with tarfile.open(self.bundle, "w:gz") as archive:
            source = b"fixture source"
            member = tarfile.TarInfo("runtime.c")
            member.size = len(source)
            archive.addfile(member, io.BytesIO(source))
        licensing.digest.cache_clear()
        (inputs / "source.lock").write_text(
            f"{licensing.digest(self.bundle)} https://example.invalid/runtime.tar.gz\n"
        )
        return inputs

    def test_runtime_requires_the_reviewed_archive_and_exact_binary(self):
        with patch.object(licensing, "Path", side_effect=lambda path: self.root / path):
            self.runtime_bundle("0" * 64)
            destination = self.root / "runtime-notices"
            self.assertIsNone(licensing.runtime_materials(self.runtime, destination, False))
            with self.assertRaisesRegex(ValueError, "source.lock"):
                licensing.runtime_materials(self.runtime, destination, True)

            self.runtime_bundle()
            self.assertEqual(licensing.runtime_materials(self.runtime, destination, True), self.bundle)
            self.assertEqual((destination / "LICENSE").read_bytes(), b"fixture license")
            self.bundle.write_bytes(b"changed runtime archive")
            licensing.digest.cache_clear()
            with self.assertRaisesRegex(ValueError, "SHA-256 pin"):
                licensing.runtime_materials(self.runtime, destination, True)

    def test_only_appdir_icon_caches_are_removed(self):
        icons = self.appdir / "usr/share/icons"
        theme = icons / "Adwaita"
        theme.mkdir(parents=True)
        (theme / "icon-theme.cache").write_bytes(b"generated cache")
        (theme / "index.theme").write_bytes(b"packaged metadata")
        other = self.root / "other-theme"
        other.mkdir()
        (other / "icon-theme.cache").write_bytes(b"outside AppDir")
        (icons / "external-theme").symlink_to(other, target_is_directory=True)

        schema = self.appdir / licensing.SCHEMA_CACHE
        schema.parent.mkdir(parents=True)
        schema.write_bytes(b"generated schema cache")
        licensing.remove_icon_caches(self.appdir)
        self.assertFalse((theme / "icon-theme.cache").exists())
        self.assertEqual((other / "icon-theme.cache").read_bytes(), b"outside AppDir")
        records, owners = licensing.bundled_files(
            self.appdir, {"index.theme": [("theme", theme / "index.theme")]}
        )
        self.assertEqual(owners, {"theme"})
        self.assertIn("Generated from the bundled schema XML files",
                      {record.get("owner") for record in records})

    def test_unmatched_bundle_file_stops_collection(self):
        fixture = self.root / "host"
        fixture.mkdir()
        component = fixture / "component"
        component.write_bytes(b"distro file")
        bundled = self.appdir / "component"
        bundled.write_bytes(component.read_bytes())
        records, owners = licensing.bundled_files(self.appdir, {"component": [("example", component)]})
        self.assertEqual(owners, {"example"})
        self.assertEqual(records[0]["owner"], "example")
        (self.appdir / "unknown").write_bytes(b"untracked fixture")
        with self.assertRaisesRegex(ValueError, "No unique installed package"):
            licensing.bundled_files(self.appdir, {"component": [("example", component)]})

    def test_collection_and_extracted_inventory_verification(self):
        self.install_icon()
        runner = self.appdir / "AppRun"
        runner.write_bytes(b"fixture entry point")
        args = argparse.Namespace(
            appdir=self.appdir, runtime=self.runtime, work=self.root,
            archive=self.archive, require_runtime_source=False,
        )
        with patch.object(licensing, "package_index", return_value=({}, {})), \
                patch.object(licensing, "distro_notices", return_value=[]), \
                patch.object(licensing, "rust_notices", return_value=([], self.root, "fixture rustc")):
            licensing.collect(args)
        self.assertTrue((self.notices / "luksferatu-MIT.txt").is_file())
        inventory = json.loads((self.notices / "inventory.json").read_text())
        self.assertIsNone(inventory["corresponding_source_asset"])
        self.assertIn("Do not redistribute", (self.notices / "SOURCE.txt").read_text())
        licensing.verify(args)
        runner.write_bytes(b"unexpected content change")
        licensing.digest.cache_clear()
        with self.assertRaisesRegex(ValueError, "does not match its inventory"):
            licensing.verify(args)

    def test_collection_canonicalizes_diricon_before_packaging(self):
        icon = self.install_icon()
        root_icon = self.appdir / icon.name
        root_icon.symlink_to(self.root / "missing-icon.svg")
        diricon = self.appdir / ".DirIcon"
        diricon.symlink_to(root_icon.name)
        args = argparse.Namespace(
            appdir=self.appdir, runtime=self.runtime, work=self.root,
            archive=self.archive, require_runtime_source=False,
        )
        with patch.object(licensing, "package_index", return_value=({}, {})), \
                patch.object(licensing, "distro_notices", return_value=[]), \
                patch.object(licensing, "rust_notices", return_value=([], self.root, "fixture rustc")):
            licensing.collect(args)

        self.assertTrue(diricon.is_file())
        self.assertEqual(diricon.readlink(), Path(icon.name))
        self.assertEqual(root_icon.readlink(), licensing.APP_ICON)
        self.assertEqual(diricon.resolve(), icon)

        extracted = self.root / "squashfs-root"
        shutil.copytree(self.appdir, extracted, symlinks=True)
        args.appdir = extracted
        licensing.verify(args)
        extracted_diricon = extracted / ".DirIcon"
        extracted_diricon.unlink()
        extracted_diricon.symlink_to(licensing.APP_ICON)
        with self.assertRaisesRegex(ValueError, r"inventory: \.DirIcon"):
            licensing.verify(args)
        extracted_diricon.unlink()
        extracted_diricon.symlink_to(icon.name)
        (extracted / licensing.APP_ICON).write_bytes(b"<svg id='changed'/>")
        licensing.digest.cache_clear()
        with self.assertRaisesRegex(ValueError, r"inventory: usr/share/icons/"):
            licensing.verify(args)
        shutil.copyfile(icon, extracted / licensing.APP_ICON)
        (extracted / licensing.LICENSE_PATH / "luksferatu-MIT.txt").write_bytes(b"changed notice")
        licensing.digest.cache_clear()
        with self.assertRaisesRegex(ValueError, "licensing materials do not match"):
            licensing.verify(args)

    def test_inventory_binds_the_corresponding_source_archive(self):
        self.install_icon()
        self.runtime_bundle()
        args = argparse.Namespace(
            appdir=self.appdir, runtime=self.runtime, work=self.root,
            archive=self.archive, require_runtime_source=True,
        )

        def fixture_source(_source, _distro, archive, _runtime, runtime_archive, _sysroot, _notices):
            archive.write_bytes(runtime_archive.read_bytes())

        with patch.object(licensing, "package_index", return_value=({}, {})), \
                patch.object(licensing, "distro_notices", return_value=[]), \
                patch.object(licensing, "rust_notices", return_value=([], self.root, "fixture rustc")), \
                patch.object(licensing, "runtime_materials", return_value=self.bundle), \
                patch.object(licensing, "source_archive", side_effect=fixture_source):
            licensing.collect(args)
        licensing.verify(args)
        self.archive.write_bytes(b"unexpected archive change")
        licensing.digest.cache_clear()
        with self.assertRaisesRegex(ValueError, "corresponding source checksum"):
            licensing.verify(args)


if __name__ == "__main__":
    unittest.main()
