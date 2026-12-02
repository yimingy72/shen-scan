"""Small supervisor regression checks; no browser or root access needed."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class LauncherTest(unittest.TestCase):
    def test_start_exit_and_readiness_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copyfile(Path(__file__).with_name('launch.py'), root / 'launch.py')
            binary = root / 'obscura'
            binary.write_text("#!/usr/bin/python3\nimport pathlib,sys,os\nassert os.environ['OBSCURA_RENDER_RESOURCE_DEADLINE_MS']=='1000'\npathlib.Path(sys.argv[sys.argv.index('--ready-file')+1]).write_text('{}')\nimport time;time.sleep(.15)\nsys.exit(7)\n")
            binary.chmod(0o700)
            profile = root / 'profile'
            profile.mkdir()
            result = subprocess.run(['/usr/bin/python3', str(root / 'launch.py'),
                                     '--user-data-dir=' + str(profile),
                                     '--remote-debugging-address=127.0.0.1',
                                     '--remote-debugging-port=19222'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 7)
            self.assertIn(b'DevTools listening on ws://127.0.0.1:19222/devtools/browser', result.stdout)
            self.assertFalse((profile / 'obscura-ready.json').exists())

    def test_invalid_listener_never_starts_child(self):
        result = subprocess.run(['/usr/bin/python3', str(Path(__file__).with_name('launch.py')),
                                 '--user-data-dir=/tmp/shen-browser-invalid',
                                 '--remote-debugging-address=0.0.0.0',
                                 '--remote-debugging-port=19222'], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'DevTools listening', result.stdout)


if __name__ == '__main__':
    unittest.main()
