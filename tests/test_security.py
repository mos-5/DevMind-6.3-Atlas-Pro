import io, tempfile, unittest, zipfile
from pathlib import Path
from devmind.analyzer import analyze_zip, AnalysisError, analyze_directory
def archive(entries):
 b=io.BytesIO()
 with zipfile.ZipFile(b,"w") as z:
  for n,v in entries:z.writestr(n,v)
 return b.getvalue()
class SecurityTests(unittest.TestCase):
 def test_traversal_rejected(self):
  with self.assertRaises(AnalysisError): analyze_zip(archive([("../evil.py","x")]))
 def test_invalid_zip_rejected(self):
  with self.assertRaises(AnalysisError): analyze_zip(b"not zip")
 def test_safe_archive(self):
  r=analyze_zip(archive([("repo/main.py","import os\\n")]))
  self.assertEqual(r["summary"]["source_files"],1)
 def test_symlink_skipped_from_local_scan(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t); outside=p.parent/"devmind-outside-test";outside.write_text("secret")
   try:
    (p/"link.py").symlink_to(outside)
    r=analyze_directory(p);self.assertEqual(r["summary"]["source_files"],0)
   finally: outside.unlink(missing_ok=True)
if __name__=="__main__":unittest.main()
