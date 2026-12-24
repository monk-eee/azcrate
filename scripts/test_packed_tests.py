from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

import packed_tests


def artifact(program: str | None, test: bool) -> str:
    return json.dumps({"reason": "compiler-artifact", "manifest_path": "/w/crates/a/Cargo.toml",
                       "profile": {"test": test}, "executable": program})


class PackedTestsTest(unittest.TestCase):
    def test_tests_and_the_programs_they_start_are_told_apart(self) -> None:
        output = "\n".join([artifact("/w/target/a-1", True), artifact("/w/target/a", False),
                            artifact(None, False), '{"reason":"build-finished","success":true}', "warning"])
        tests, programs = packed_tests.built(output)
        self.assertEqual([Path(test["program"]).name for test in tests], ["a-1"])
        self.assertEqual(Path(tests[0]["folder"]), Path("/w/crates/a"))
        self.assertEqual(programs, ["/w/target/a"])

    @unittest.skipIf(os.name == "nt", "needs an executable script")
    def test_one_failing_program_fails_the_run_after_the_others_ran(self) -> None:
        before = Path.cwd()
        with tempfile.TemporaryDirectory() as folder:
            os.chdir(folder)
            self.addCleanup(os.chdir, before)
            root = Path.cwd()
            Path("Cargo.toml").write_text('[package]\nname = "a"\n', encoding="utf-8")
            tests = []
            for name, code in (("bad", 1), ("good", 0)):
                Path(name).write_text(f"#!{sys.executable}\nopen('{name}.ran', 'w')\nraise SystemExit({code})\n")
                Path(name).chmod(0o755)
                tests.append({"program": str(root / name), "folder": str(root)})
            Path(packed_tests.LIST).write_text(json.dumps(tests), encoding="utf-8")
            with tarfile.open("t.tar.gz", "w:gz") as tar:
                for name in (packed_tests.LIST, "bad", "good"):
                    tar.add(name)
            with self.assertRaisesRegex(SystemExit, "1 of 2 failed.*bad"):
                packed_tests.run(Path("t.tar.gz"))
            self.assertTrue(Path("good.ran").exists())
            os.chdir(before)


if __name__ == "__main__":
    unittest.main()
