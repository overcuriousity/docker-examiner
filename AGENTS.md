# AGENTS.md

docker-examiner reassembles and inspects Docker overlay2 data directories from forensic images, offline and without a Docker daemon, for incident responders.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.3**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.3/manifest

- Language: python (standard library only). Kind: cli and tui.
- Read the manifest files in number order before changing behaviour or ops; `51-python.md` holds the Python rules.

## Deviations

| Rule | Deviation | Why | Status |
|---|---|---|---|
| PY-02 | About 190 ruff findings under the manifest's rule sets (long lines, blind `except`, f-strings without placeholders, old `Optional` syntax). The lint job is non-blocking. | Not cleaned up yet. | planned |
| PY-03 | No strict type check. | Not set up yet. | planned |
| COD-02 | Section-banner comments (`# ── … ──`). | Not trimmed yet. | planned |
| COD-08 | Test names like `test_two_layers`, not sentences. | Not renamed yet. | planned |

## Layout

- `docker_forensics.py` the CLI and the overlay2 reader; `docker_tui.py` the curses TUI (`--tui`).
- `tests/test_forensics.py` tests on synthetic Docker roots.

## Commands

- `uv sync --extra dev && uv run pytest`
- `uvx ruff check . && uvx ruff format --check .`
- Release: set `version` in `pyproject.toml`, add its `## [YYYY.M.N] - date` section to `CHANGELOG.md`, then push the tag `vYYYY.M.N`.
