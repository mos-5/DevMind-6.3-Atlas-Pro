"""Safe, non-executing repository inspection. Results are estimates, not proofs."""
from __future__ import annotations
import ast, json, os, re, stat, tempfile, zipfile
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath
from typing import Any

MAX_ARCHIVE_BYTES = 30 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024
MAX_FILES = 8000
MAX_SINGLE_FILE = 5 * 1024 * 1024
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build"}
JS_IMPORT_RE = re.compile(r"""(?:import\s+(?:[^'"]*?\s+from\s+)?|export\s+[^'"]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""")
JS_SYMBOL_RE = re.compile(r"\b(?:function|class|interface|type|enum)\s+([A-Za-z_$][\w$]*)|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)\s*=>|function\b)")
SECRET_PATTERNS = [
    ("POSSIBLE_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("POSSIBLE_TOKEN", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{16,}['\"]")),
]
class AnalysisError(ValueError): pass

def _safe_members(zf: zipfile.ZipFile):
    infos, total, safe = zf.infolist(), 0, []
    if len(infos) > MAX_FILES: raise AnalysisError(f"Archive has more than {MAX_FILES} entries.")
    for info in infos:
        name = info.filename.replace("\\", "/")
        p = PurePosixPath(name)
        mode = info.external_attr >> 16
        if p.is_absolute() or any(x in ("..", "") for x in p.parts) or name.startswith("/") or (len(name)>1 and name[1]==":"):
            raise AnalysisError("Unsafe path detected in ZIP archive.")
        if stat.S_ISLNK(mode): raise AnalysisError("Symbolic links are not accepted.")
        if info.file_size > MAX_SINGLE_FILE: raise AnalysisError("An archive member exceeds the 5 MiB limit.")
        total += info.file_size
        if total > MAX_UNCOMPRESSED_BYTES: raise AnalysisError("Uncompressed archive size limit exceeded.")
        if not info.is_dir(): safe.append(info)
    return safe

def _extract(data: bytes, dest: Path):
    if len(data) > MAX_ARCHIVE_BYTES: raise AnalysisError("ZIP upload exceeds the 30 MiB limit.")
    from io import BytesIO
    try: zf = zipfile.ZipFile(BytesIO(data))
    except (zipfile.BadZipFile, OSError) as e: raise AnalysisError("Invalid ZIP archive.") from e
    extracted=[]
    with zf:
        for info in _safe_members(zf):
            rel=PurePosixPath(info.filename.replace("\\","/"))
            target=dest.joinpath(*rel.parts)
            if dest.resolve() not in target.resolve().parents: raise AnalysisError("Archive path escapes extraction root.")
            target.parent.mkdir(parents=True,exist_ok=True)
            written=0
            with zf.open(info) as src, target.open("wb") as out:
                while True:
                    chunk=src.read(65536)
                    if not chunk: break
                    written += len(chunk)
                    if written > MAX_SINGLE_FILE: raise AnalysisError("Expanded file exceeded size limit.")
                    out.write(chunk)
            extracted.append(target)
    if not extracted: raise AnalysisError("ZIP contains no files.")
    return extracted

def _root(files, base):
    tops={p.relative_to(base).parts[0] for p in files if p.relative_to(base).parts}
    if len(tops)==1 and (base/next(iter(tops))).is_dir(): return base/next(iter(tops))
    return base

def _python(path, rel):
    try:
        src=path.read_text(encoding="utf-8")
        tree=ast.parse(src, filename=rel)
    except (UnicodeDecodeError, SyntaxError) as e:
        return [], [], [{"severity":"warning","code":"PYTHON_PARSE_ERROR","file":rel,"line":getattr(e,"lineno",None),"message":f"Python parse failed: {type(e).__name__}"}], 0
    imports=[]; symbols=[]; findings=[]; complexity=1
    for node in ast.walk(tree):
        if isinstance(node,ast.Import): imports += [a.name for a in node.names]
        elif isinstance(node,ast.ImportFrom):
            if node.module: imports.append("."*node.level+node.module)
        elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            symbols.append({"name":node.name,"kind":"class" if isinstance(node,ast.ClassDef) else "function","line":node.lineno})
        elif isinstance(node,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.Try,ast.ExceptHandler,ast.With,ast.AsyncWith,ast.IfExp,ast.comprehension)):
            complexity += 1
    for n,line in enumerate(src.splitlines(),1):
        if "TODO" in line or "FIXME" in line:
            findings.append({"severity":"info","code":"TODO_MARKER","file":rel,"line":n,"message":"TODO/FIXME marker found."})
        for code,pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append({"severity":"warning","code":code,"file":rel,"line":n,"message":"Possible hard-coded credential pattern. Verify manually; false positives are possible."})
    if complexity > 20:
        findings.append({"severity":"info","code":"HIGH_COMPLEXITY_HEURISTIC","file":rel,"line":None,"message":f"Approximate Python decision-point score is {complexity}; consider reviewing function complexity."})
    return imports,symbols,findings,complexity

def _javascript(path, rel):
    try: src=path.read_text(encoding="utf-8")
    except UnicodeDecodeError: return [],[],[{"severity":"warning","code":"TEXT_DECODE_ERROR","file":rel,"line":None,"message":"File is not valid UTF-8."}],0
    imports=JS_IMPORT_RE.findall(src); symbols=[]
    for m in JS_SYMBOL_RE.finditer(src):
        symbols.append({"name":m.group(1) or m.group(2),"kind":"declaration","line":src.count("\n",0,m.start())+1})
    findings=[]
    for n,line in enumerate(src.splitlines(),1):
        if "TODO" in line or "FIXME" in line: findings.append({"severity":"info","code":"TODO_MARKER","file":rel,"line":n,"message":"TODO/FIXME marker found."})
        for code,pat in SECRET_PATTERNS:
            if pat.search(line): findings.append({"severity":"warning","code":code,"file":rel,"line":n,"message":"Possible hard-coded credential pattern. Verify manually; false positives are possible."})
    return imports,symbols,findings,1

def _resolve(rel,module,known):
    p=PurePosixPath(rel); c=[]
    if p.suffix==".py":
        if module.startswith("."):
            level=len(module)-len(module.lstrip(".")); tail=module[level:]
            parts=list(p.parent.parts); parts=parts[:max(0,len(parts)-level+1)] if level else parts
            base=PurePosixPath(*parts)
            mod=str(base/tail.replace(".","/")) if tail else str(base)
        else: mod=module.replace(".","/")
        if mod and mod!=".": c += [mod+".py",mod+"/__init__.py"]
    elif module.startswith("."):
        raw=str(p.parent/module)
        c += [raw+x for x in (".js",".jsx",".mjs",".cjs",".ts",".tsx")]
        c += [raw+"/index"+x for x in (".js",".jsx",".ts",".tsx")]
    for x in c:
        if str(PurePosixPath(x)) in known: return str(PurePosixPath(x))
    return None

def analyze_directory(root: Path):
    root=root.resolve()
    all_files=[]
    for base,dirs,names in os.walk(root,followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (Path(base)/d).is_symlink()]
        for name in names:
            p=Path(base)/name
            if not p.is_symlink() and p.is_file(): all_files.append(p)
            if len(all_files)>MAX_FILES: raise AnalysisError(f"Repository exceeds {MAX_FILES} files.")
    all_files.sort()
    rels=[p.relative_to(root).as_posix() for p in all_files]
    known=set(rels); nodes=[]; edges=[]; findings=[]; symbols_total=0; complexity_total=0; source_count=0
    for path,rel in zip(all_files,rels):
        if path.suffix.lower() not in SOURCE_SUFFIXES: continue
        source_count += 1
        if path.stat().st_size>MAX_SINGLE_FILE:
            findings.append({"severity":"warning","code":"SOURCE_TOO_LARGE","file":rel,"line":None,"message":"Source file exceeds analysis size limit."}); continue
        if path.suffix.lower()==".py": imports,symbols,local,complexity=_python(path,rel)
        else: imports,symbols,local,complexity=_javascript(path,rel)
        findings.extend(local); symbols_total += len(symbols); complexity_total += complexity
        nodes.append({"path":rel,"language":path.suffix.lower().lstrip("."),"symbols":symbols})
        for module in imports:
            target=_resolve(rel,module,known)
            if target and target!=rel: edges.append({"source":rel,"target":target,"import":module})
    names={Path(x).name.lower() for x in rels}
    for expected,code,msg in [
        ("readme.md","MISSING_README","README.md is missing."),
        ("license","MISSING_LICENSE","No LICENSE file found."),
        ("contributing.md","MISSING_CONTRIBUTING","CONTRIBUTING.md is missing."),
        ("security.md","MISSING_SECURITY_POLICY","SECURITY.md is missing."),
    ]:
        if expected not in names: findings.append({"severity":"info","code":code,"file":None,"line":None,"message":msg})
    manifests=[]
    for rel in rels:
        p=root/rel
        if Path(rel).name.lower() in {"requirements.txt","pyproject.toml","package.json","poetry.lock","package-lock.json","pnpm-lock.yaml","yarn.lock"}:
            manifests.append(rel)
    return {
      "schema_version":"1.1","engine":"DevMind 6.3 Atlas Pro",
      "summary":{"files_total":len(rels),"source_files":source_count,"symbols":symbols_total,"resolved_dependencies":len(edges),"findings":len(findings),"approx_complexity_score":complexity_total},
      "files":rels,"nodes":nodes,"edges":edges,"findings":findings,"dependency_manifests":manifests,
      "limitations":["Python parsing uses the standard-library AST; JavaScript/TypeScript parsing is heuristic, not a compiler.","Dependency resolution is best-effort and may miss aliases, dynamic imports, package exports, and runtime loading.","Credential matches are heuristic and can be false positives or miss secrets.","This tool is not a security audit, test runner, compiler, or proof of correctness."]
    }

def analyze_zip(data: bytes):
    with tempfile.TemporaryDirectory(prefix="devmind-") as tmp:
        base=Path(tmp); files=_extract(data,base); return analyze_directory(_root(files,base))

def analyze_impact(report: dict, changed_file: str):
    known=set(report.get("files",[])); normalized=PurePosixPath(changed_file).as_posix()
    if normalized not in known: raise AnalysisError("Changed file is not present in this report.")
    reverse=defaultdict(set)
    for e in report.get("edges",[]):
        if isinstance(e,dict) and isinstance(e.get("source"),str) and isinstance(e.get("target"),str): reverse[e["target"]].add(e["source"])
    seen=set(); queue=deque([normalized])
    while queue:
        cur=queue.popleft()
        for dependent in reverse[cur]:
            if dependent not in seen and dependent!=normalized: seen.add(dependent); queue.append(dependent)
    return {"changed_file":normalized,"potentially_affected_files":sorted(seen),"count":len(seen),"method":"transitive reverse traversal over resolved static import edges","caveat":"Impact is an estimate. Unresolved/dynamic dependencies and runtime behavior may be missed."}
