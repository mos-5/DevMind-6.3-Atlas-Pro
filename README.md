# DevMind 6.3 Atlas Pro

**Local-first codebase intelligence for developers.** DevMind inspects source repositories without executing the submitted code and produces a structured report with dependency links, symbol inventory, maintainability signals, heuristic credential-pattern alerts, and change-impact estimates.

> **Release status:** 6.3.0 — feature-rich community release candidate. It is not a certified security scanner, compiler, test runner, or guarantee of correctness.

## Highlights

- Browser dashboard for ZIP repository uploads.
- Local CLI scan for directories (`devmind scan ./project`).
- Python AST import and symbol extraction.
- Heuristic JavaScript/TypeScript import and declaration extraction.
- Best-effort local dependency graph.
- Reverse dependency traversal for change-impact estimates.
- TODO/FIXME markers, approximate complexity signals, and possible hard-coded credential patterns.
- Missing repository-documentation checks.
- JSON report export.
- ZIP traversal, symlink, file-count, archive-size, and per-file-size protections.
- No third-party runtime dependencies; Python standard library only.

## Requirements

- Python 3.10+
- A modern browser for the dashboard

## Quick start

```bash
git clone https://github.com/YOUR-USERNAME/DevMind-6.3-Atlas-Pro.git
cd DevMind-6.3-Atlas-Pro
python -m devmind
```

Open http://127.0.0.1:8000.

Upload a ZIP archive exported from GitHub. The dashboard accepts ZIP files up to 30 MiB.

## CLI

Analyze a local folder:

```bash
python -m devmind.cli scan ./path/to/repository
```

Write a JSON report:

```bash
python -m devmind.cli scan ./path/to/repository --json devmind-report.json
```

Run the dashboard on another port:

```bash
python -m devmind.cli serve --host 127.0.0.1 --port 8000
```

The default server binds to loopback. **Do not expose this development server directly to the public internet.** It has no user authentication, TLS termination, multi-tenant isolation, or production deployment hardening.

## API

- `GET /api/v1/health` — health and version.
- `POST /api/v1/analyze` — raw ZIP request body; returns a JSON analysis report.
- `POST /api/v1/impact` — JSON `{ "report": ..., "changed_file": "src/file.py" }`.

## Security and privacy

- Repository files are read as data; DevMind does not import, execute, install, or run them.
- ZIP members are validated before extraction.
- Analysis runs in a temporary directory that is removed after the report is produced.
- The app has no telemetry or external AI calls.
- Do not upload private or sensitive repositories to a server you do not control.
- See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Supported analysis

| Area | Current behavior |
|---|---|
| Python | AST-based imports, functions/classes, parse errors, approximate complexity |
| JavaScript/TypeScript | Regex-based imports and common declarations |
| Dependency graph | Relative/local imports that match known files |
| Change impact | Transitive reverse traversal of resolved links |
| Repository hygiene | README, LICENSE, CONTRIBUTING, SECURITY presence |
| Heuristic signals | TODO/FIXME and possible credential patterns |

## Known limitations

Static analysis cannot establish that software works, is secure, or is free of defects. JavaScript/TypeScript parsing is heuristic and not a full language parser. Dependency resolution may miss aliases, dynamic imports, package exports, namespace packages, generated code, and runtime loading. Credential patterns may produce false positives and false negatives. The complexity score is a rough repository-level signal, not a formal cyclomatic-complexity measurement.

## Development

```bash
python -m unittest discover -s tests -v
python -m compileall -q devmind tests
```

## Roadmap

- Full parser integrations for more languages.
- Git-provider OAuth and repository synchronization.
- Persistent workspaces and historical comparison.
- Pluggable analyzers and policy configuration.
- Background jobs, authentication, rate limiting, and production deployment profile.
- Optional AI explanations behind explicit provider configuration.

Roadmap items are **not included** in this release.

## License

MIT. See [LICENSE](LICENSE).
