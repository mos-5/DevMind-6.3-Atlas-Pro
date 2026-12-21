import argparse, json
from pathlib import Path
from .analyzer import analyze_directory, analyze_impact, AnalysisError
from .server import serve
def main():
    p=argparse.ArgumentParser(prog="devmind",description="DevMind 6.3 Atlas Pro")
    sub=p.add_subparsers(dest="command")
    web=sub.add_parser("serve",help="Launch the local dashboard"); web.add_argument("--host",default="127.0.0.1"); web.add_argument("--port",type=int,default=8000)
    scan=sub.add_parser("scan",help="Analyze a local repository without executing its code"); scan.add_argument("path",type=Path); scan.add_argument("--json",dest="output",type=Path)
    args=p.parse_args()
    try:
        if args.command in (None,"serve"): serve(getattr(args,"host","127.0.0.1"),getattr(args,"port",8000)); return 0
        if args.command=="scan":
            if not args.path.exists() or not args.path.is_dir(): p.error("path must be an existing directory")
            report=analyze_directory(args.path)
            rendered=json.dumps(report,indent=2,ensure_ascii=False)
            if args.output: args.output.write_text(rendered+"\\n",encoding="utf-8"); print(f"Report written to {args.output}")
            else: print(rendered)
            return 0
    except (AnalysisError,OSError) as e: print(f"DevMind error: {e}"); return 2
    return 0
if __name__=="__main__": raise SystemExit(main())
