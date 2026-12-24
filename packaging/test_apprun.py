import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class AppRunTests(unittest.TestCase):
    def test_direct_and_runtime_launch_with_private_loader_cache(self):
        source = Path(__file__).with_name("AppRun")
        for runtime_launch in (False, True):
            with self.subTest(runtime_launch=runtime_launch), tempfile.TemporaryDirectory() as fixture:
                root = Path(fixture)
                appdir = root / "Extracted AppDir ż"
                binary = appdir / "usr/bin"
                loaders = appdir / "usr/lib/gdk-pixbuf-2.0/loaders"
                binary.mkdir(parents=True)
                loaders.mkdir(parents=True)
                loader = loaders / "fixture loader.so"
                loader.touch()
                apprun = appdir / "AppRun"
                shutil.copyfile(source, apprun)
                apprun.chmod(0o700)
                self.program(
                    binary / "gdk-pixbuf-query-loaders",
                    '[ "$#" -eq 1 ] || exit 1\nprintf "%s\\n" "$1"\n',
                )
                self.program(
                    binary / "luksferatu",
                    'printf "%s\\n" "$APPDIR" "$LUKSFERATU_APPIMAGE_BUNDLE" '
                    '"$LUKSFERATU_HOST_XDG_DATA_DIRS" "$GDK_PIXBUF_MODULE_FILE" "$1"\n'
                    'cat "$GDK_PIXBUF_MODULE_FILE"\n',
                )
                runtime = root / "runtime"
                tools = root / "host-bin"
                tools.mkdir()
                for tool in ("mktemp", "rm"):
                    executable = shutil.which(tool)
                    self.assertIsNotNone(executable)
                    self.program(
                        tools / tool,
                        '[ -z "${LD_LIBRARY_PATH:-}" ] && [ -z "${GSETTINGS_SCHEMA_DIR:-}" ] || exit 1\n'
                        'printf "%s\\n" "${0##*/}" >> "$HOST_TOOL_LOG"\n'
                        f'exec "{executable}" "$@"\n',
                    )
                env = dict(
                    os.environ, XDG_DATA_DIRS="/desktop/share", XDG_RUNTIME_DIR=str(runtime),
                    HOST_TOOL_LOG=str(root / "host-tools.log"), PATH=f"{tools}:{os.defpath}",
                )
                env.pop("APPDIR", None)
                env.pop("LD_LIBRARY_PATH", None)
                env.pop("GSETTINGS_SCHEMA_DIR", None)
                if runtime_launch:
                    runtime.mkdir(mode=0o700)
                    env["APPDIR"] = str(appdir)
                result = subprocess.run(
                    [str(apprun), "argument with spaces ż"], env=env, text=True,
                    capture_output=True, check=True, timeout=10,
                )
                bundled_dir, is_bundle, host_data_dirs, cache, argument, loader_path = result.stdout.splitlines()
                self.assertEqual((bundled_dir, is_bundle, host_data_dirs), (str(appdir), "1", "/desktop/share"))
                self.assertEqual(argument, "argument with spaces ż")
                self.assertEqual(loader_path, str(loader))
                self.assertEqual(Path(cache).parent.parent, runtime if runtime_launch else Path("/tmp"))
                self.assertFalse(Path(cache).parent.exists())
                self.assertEqual(
                    (root / "host-tools.log").read_text().splitlines(),
                    ["mktemp", "rm"] if runtime_launch else ["mktemp", "mktemp", "rm"],
                )

    @staticmethod
    def program(path, script):
        path.write_text("#!/bin/sh\nset -eu\n" + script)
        path.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
