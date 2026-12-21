# Architecture

DevMind is a small local-first Python application.

1. **Input boundary:** ZIP upload or a local directory path.
2. **Archive validation:** limits entry count, compressed upload size, total uncompressed size, individual file size, traversal paths, and symlinks.
3. **Static analyzers:** Python uses `ast`; JavaScript and TypeScript use intentionally limited regular expressions.
4. **Graph builder:** resolves a subset of local imports against known repository paths.
5. **Report:** emits a versioned JSON structure containing summary metrics, files, symbols, edges, findings, manifests, and limitations.
6. **Impact estimator:** walks reverse edges from a changed file.
7. **Presentation:** static HTML/CSS/JS dashboard served from the local Python HTTP server.

No repository code is executed. No package manager is invoked. No external network calls are made by the application.
