import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "native_release", Path(__file__).with_name("native") / "release-info.py",
)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class NativeReleaseTests(unittest.TestCase):
    def test_requires_debian_abi_ceilings(self):
        self.assertEqual(
            release.required_abis("Name: GLIBC_2.9\nName: GLIBC_2.36\nName: GLIBCXX_3.4.30"),
            {"GLIBC": "2.36", "GLIBCXX": "3.4.30"},
        )
        for forbidden in ("GLIBC_2.39", "GLIBCXX_3.4.31", "CXXABI_1.3.14", "GLIBC_PRIVATE"):
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                release.required_abis(f"Name: GLIBC_2.36\nName: {forbidden}")
        with self.assertRaisesRegex(ValueError, "No versioned glibc ABI"):
            release.required_abis("Name: GLIBCXX_3.4.30")

    def test_rejects_private_library_paths(self):
        with patch.object(release, "command", side_effect=[
            "  Class: ELF64\n  Machine: Advanced Micro Devices X86-64\n",
            "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]",
            " 0x000000000000001d (RUNPATH) Library runpath: [$ORIGIN/lib]",
        ]), self.assertRaisesRegex(ValueError, "private shared-library search path"):
            release.dynamic_requirements(Path("luksferatu"))

    def test_distributed_dependencies_exclude_pure_build_and_dev_branches(self):
        metadata = {
            "packages": [{"id": name, "name": name, "version": "1.0.0"}
                         for name in ("app", "build", "dev", "normal", "shared")],
            "resolve": {"root": "app", "nodes": [
                {"id": "app", "deps": [
                    {"pkg": "normal", "dep_kinds": [{"kind": None}]},
                    {"pkg": "build", "dep_kinds": [{"kind": "build"}]},
                    {"pkg": "dev", "dep_kinds": [{"kind": "dev"}]},
                ]},
                {"id": "normal", "deps": [{"pkg": "shared", "dep_kinds": [{"kind": None}]}]},
                {"id": "shared", "deps": []},
            ]},
        }
        self.assertEqual(["normal", "shared"], [item["id"] for item in release.normal_dependencies(metadata)])


if __name__ == "__main__":
    unittest.main()
