import tempfile, unittest
from pathlib import Path
from devmind.analyzer import analyze_directory, analyze_impact

class AnalyzerTests(unittest.TestCase):
    def test_python_import_and_symbol(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)
            (p / "core.py").write_text("def run():\n    return 1\n")
            (p / "main.py").write_text("import core\n")
            report = analyze_directory(p)
            self.assertEqual(report["summary"]["source_files"], 2)
            self.assertEqual(len(report["edges"]), 1)
            symbols = {s["name"] for n in report["nodes"] for s in n["symbols"]}
            self.assertIn("run", symbols)

    def test_impact_reverse(self):
        report = {"files": ["a.py", "b.py", "c.py"], "edges": [
            {"source": "b.py", "target": "a.py"},
            {"source": "c.py", "target": "b.py"}]}
        result = analyze_impact(report, "a.py")
        self.assertEqual(result["potentially_affected_files"], ["b.py", "c.py"])

    def test_todo_and_possible_secret(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)
            (p / "a.py").write_text('# TODO fix\nAPI_KEY = "12345678901234567890"\n')
            report = analyze_directory(p)
            codes = {f["code"] for f in report["findings"]}
            self.assertIn("TODO_MARKER", codes)
            self.assertIn("POSSIBLE_TOKEN", codes)

if __name__ == "__main__":
    unittest.main()
