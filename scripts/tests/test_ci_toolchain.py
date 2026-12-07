"""Exercise hosted Cargo selection with a simulated compiler and test binary."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('runner', ROOT / 'scripts/ci/run-cargo-tests.py')
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class HostedCargoTests(unittest.TestCase):
    def run_hosted(self, flags, outputs):
        with patch.dict(RUNNER.os.environ, {'SIWORLD_REAL_CARGO': 'cargo'}), \
                patch.object(RUNNER.sys, 'argv', ['runner.py', '--hosted', *flags]), \
                patch.object(RUNNER, 'run', side_effect=outputs) as run:
            RUNNER.main()
            return run.call_args_list

    def test_hosted_job_rejects_unfiltered_or_ignored_tests(self):
        for flags in [[], ['--', '--exact'], ['checks::roundtrip', '--', '--ignored']]:
            with self.subTest(flags=flags), self.assertRaises(SystemExit):
                self.run_hosted(flags, [])

    def test_hosted_job_requires_one_executed_test(self):
        compiled = json.dumps({
            'reason': 'compiler-artifact',
            'executable': '/tmp/fixture',
            'profile': {'test': True},
            'target': {'name': 'fixture', 'src_path': '/tmp/fixture.rs'},
        })
        flags = ['checks::roundtrip', '--', '--exact']
        listed = 'checks::roundtrip: test\n'
        with self.assertRaisesRegex(SystemExit, 'did not execute'):
            self.run_hosted(flags, [
                compiled, listed, 'test result: ok. 0 passed; 0 failed; 1 ignored;\n',
            ])
        calls = self.run_hosted(flags, [
            compiled, listed, 'test result: ok. 1 passed; 0 failed; 0 ignored;\n',
        ])
        self.assertEqual(calls[-1].args[0], ['/tmp/fixture', 'checks::roundtrip', '--exact'])
