"""The generated files are current, and the completion scripts complete in real shells (the
shells that are installed; the test container has all three)."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from proxyctl.cli import build_parser, completion, spec

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def gen_docs():
    s = importlib.util.spec_from_file_location("gen_docs", os.path.join(ROOT, "tools",
                                                                        "gen_docs.py"))
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


class GeneratedTest(unittest.TestCase):
    def test_committed_files_are_current(self):
        g = gen_docs()
        self.assertEqual(g.stale(g.render()), [])

    def test_the_completion_table_matches_the_parser(self):
        root = spec.tree(build_parser())
        by_path = {" ".join(c.path): c for c in root.walk()}
        for (path, dest), what in spec.COMPLETES.items():
            args = [a for a in by_path[path].args if a.completes == what]
            self.assertTrue(args, f"{path} {dest}")

    def test_every_command_has_a_man_page_and_a_reference_entry(self):
        files = gen_docs().render()
        for cmd in spec.tree(build_parser()).subs:
            self.assertIn(f"docs/man/proxyctl-{cmd.path[0]}.8", files)
            self.assertIn(f"## {cmd.name}\n", files["docs/cli.md"])


class Shells(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.names = os.path.join(self.tmp.name, "names")
        with open(self.names, "w") as f:
            f.write("de-1\nnl-2\n")

    def script(self, shell):
        path = os.path.join(self.tmp.name, "proxyctl." + shell)
        with open(path, "w") as f:
            f.write(completion.script(build_parser(), shell))
        return path

    def run_shell(self, argv):
        env = {"PATH": "/usr/bin:/bin", "HOME": self.tmp.name, "PROXYCTL_NAMES": self.names}
        r = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout.split()


@unittest.skipIf(sys.platform == "darwin", "macOS's own bash is too old for the bash script")
@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class BashTest(Shells):
    def complete(self, line):
        words = line.split(" ")
        code = (f". '{self.script('bash')}'; COMP_WORDS=({' '.join(repr(w) for w in words)}); "
                f"COMP_CWORD={len(words) - 1}; _proxyctl; printf '%s\\n' \"${{COMPREPLY[@]}}\"")
        return self.run_shell(["bash", "--norc", "-c", code])

    def test_commands_options_names(self):
        self.assertIn("guard", self.complete("proxyctl gu"))
        self.assertEqual(self.complete("proxyctl guard kill a"), ["add"])
        self.assertLessEqual({"auto", "de-1", "nl-2"}, set(self.complete("proxyctl use ")))
        self.assertEqual(self.complete("proxyctl route add x --via d"), ["direct", "de-1"])
        self.assertEqual(self.complete("proxyctl pin add 10810 n"), ["nl-2"])
        self.assertEqual(self.complete("proxyctl preset apply ir"), ["iran"])
        self.assertEqual(self.complete("proxyctl sub add --name "), [])


@unittest.skipUnless(shutil.which("fish"), "fish is not installed")
class FishTest(Shells):
    def complete(self, line):
        code = f"source '{self.script('fish')}'; complete -C'{line}'"
        out = subprocess.run(["fish", "--no-config", "-c", code], capture_output=True, text=True,
                             env={"PATH": "/usr/bin:/bin", "HOME": self.tmp.name,
                                  "PROXYCTL_NAMES": self.names}, timeout=30)
        self.assertEqual(out.stderr, "")
        return [ln.split("\t")[0] for ln in out.stdout.splitlines()]

    def test_commands_and_names(self):
        self.assertIn("guard", self.complete("proxyctl gu"))
        self.assertIn("add", self.complete("proxyctl guard kill "))
        self.assertIn("de-1", self.complete("proxyctl use "))
        self.assertIn("nl-2", self.complete("proxyctl route add x --via "))
        self.assertNotIn("de-1", self.complete("proxyctl preset apply "))


@unittest.skipUnless(shutil.which("zsh"), "zsh is not installed")
class ZshTest(Shells):
    def complete(self, *words):
        """What the script passes to compadd (a stand-in records it)."""
        code = ("compadd() { shift; print -rl -- $@ }; _files() { print -r -- @files }; "
                f"words=({' '.join(repr(w) for w in words)}); CURRENT={len(words)}; "
                f". '{self.script('zsh')}'")
        return self.run_shell(["zsh", "-f", "-c", code])

    def test_commands_and_names(self):
        self.assertIn("guard", self.complete("proxyctl", ""))
        self.assertIn("kill", self.complete("proxyctl", "guard", ""))
        self.assertIn("nl-2", self.complete("proxyctl", "use", ""))
        self.assertEqual(self.complete("proxyctl", "init", "--mode", ""), ["managed", "external"])
        self.assertEqual(self.complete("proxyctl", "guard", "render", "--to", ""), ["@files"])


if __name__ == "__main__":
    unittest.main()
