"""docs/CODE-MAP.md names files and functions; each must exist where it says."""
import ast
import re
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parents[2]
MAP = ROOT / "docs" / "CODE-MAP.md"


def _defined_in(path: Path) -> set[str]:
    """Functions, classes, methods and settings of a module: `f`, `C`, `C.f`, `X`."""
    names = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            names |= {target.id for target in node.targets if isinstance(target, ast.Name)}
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                names |= {f"{node.name}.{part.name}" for part in node.body
                          if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))}
    return names


class CodeMapTests(SimpleTestCase):
    def setUp(self):
        if not MAP.exists():
            self.skipTest("the image does not carry docs/")
        self.quoted = re.findall(r"`([^`]+)`", MAP.read_text(encoding="utf-8"))
        self.files = [name for name in self.quoted
                      if re.match(r"(server|agent|relay|cli)/[^<]+$", name)]

    def test_every_file_exists(self):
        self.assertGreater(len(self.files), 20)
        for name in self.files:
            self.assertTrue((ROOT / name).exists(), name)

    def test_every_function_exists(self):
        defined = set()
        for name in self.files:
            if name.endswith(".py"):
                defined |= _defined_in(ROOT / name)
            elif name.endswith(".js"):
                defined |= set(re.findall(r"^(?:async )?function (\w+)", (ROOT / name).read_text(encoding="utf-8"), re.M))
        named = [name[:-2] for name in self.quoted if re.fullmatch(r"[A-Za-z_.]+\(\)", name)]
        self.assertGreater(len(named), 15)
        for name in named:
            self.assertIn(name, defined)
