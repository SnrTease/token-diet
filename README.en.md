# tokendiet

[Русский](README.md) | **English**

Local analyzer that shows which files eat your context window, generates ignore rules for them, and extracts code skeletons.

![version](https://img.shields.io/badge/version-v0.1.1-4d5b6b?style=flat-square)
![python](https://img.shields.io/badge/python-3.11%2B-34557d?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-3f6650?style=flat-square)
![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-50535c?style=flat-square)

![tokendiet demo: excluding lock files, bundles and logs brings the project under a 200k budget](docs/assets/demo.gif)

| Treemap and budget | File skeleton | Ignore preview |
|:---:|:---:|:---:|
| ![Treemap with the token budget exceeded](docs/assets/main.png) | ![Skeleton of a Python file](docs/assets/skeleton.png) | ![Diff preview of a generated ignore file](docs/assets/ignore-diff.png) |

The screenshots show a fictional project. The interface is in Russian.

## Features

- **Scan by category.** Every file is assigned to one of nine categories: code, config, docs, lock files, bundles, data, logs, tests and fixtures, binaries. Files already covered by `.gitignore`, `.claudeignore` or `.cursorignore`, including nested ones, are marked and left out of the totals.
- **Context budget.** A before/after bar for a 32k, 128k, 200k or 1M window, updated instantly as you exclude files.
- **Presets and manual control.** Six presets cut whole categories. Any file or folder can be excluded or returned from the treemap or the table.
- **Treemap.** Squarified canvas treemap with zoom, breadcrumbs, tooltips and a file inspector.
- **Ignore generator.** Builds `.claudeignore` or `.cursorignore` rules, shows a diff, and lets you copy, download or write the file after a confirmation. Existing lines are never changed or removed.
- **Code skeletons.** Signatures without bodies for one file, or a Markdown skeleton of the whole project with its directory tree and the token savings.

## Quick Start

Requires Python 3.11 or newer.

```console
git clone https://github.com/SnrTease/token-diet.git
cd token-diet
python -m pip install .
tokendiet path/to/project
```

The panel opens in an app window of Edge, Chrome or Chromium, or in the default browser if none is found.

| Option | Effect |
|---|---|
| `path` | Project folder, the current one by default |
| `--port N` | Use exactly this port; fails if it is taken |
| `--tab` | Open a browser tab instead of an app window |
| `--no-open` | Start the server only |
| `--version` | Print the version |

Stop the server with `Ctrl+C`. Closing the window does not stop it.

### Exact token counts

```console
python -m pip install ".[exact]"
```

This adds `tiktoken`. tokendiet uses it only if the `o200k_base` dictionary is already in the local `tiktoken` cache, and never downloads it. To fill the cache, run this once yourself; it does use the network:

```console
python -c "import tiktoken; tiktoken.get_encoding('o200k_base')"
```

The header of the panel shows the active mode, `approx` or `tiktoken`; hover over it to see why.

## Usage

| Input | Action |
|---|---|
| `/` | Focus the search field |
| `Esc` | Close the dialog, then the inspector, then clear the search |
| `Backspace` outside inputs | Go one folder up |
| Click a folder or breadcrumb | Zoom to it |
| Click a file | Open the inspector |
| Right-click a block | Exclude or return it |
| `−` / `+` in the table | Exclude or return the file |

### What the ignore files do

`.cursorignore` is a documented Cursor feature. The effect of `.claudeignore` depends on the tool that reads it: in Claude Code the documented way to block reading is `permissions.deny` with rules such as `Read(./path)`. Check that your tool honors the file before you rely on it, and do not treat either file as protection for secrets.

## Security & Architecture

- **Loopback only.** The server binds to `127.0.0.1`, on the first free port from 7431. The address is not configurable.
- **Request checks.** `Host` must match the server. A foreign or `null` `Origin` is refused. Every POST request needs `X-Tokendiet-Action: 1`. Framing is denied, and the Content Security Policy allows only the page's own script and style, by hash.
- **Confined to the project.** The folder is set on the command line and cannot be changed from the panel. Each requested path is resolved and checked with `is_relative_to(root_dir)`. Symlinks and Windows junctions are not followed.
- **Careful writes.** Only `.claudeignore` and `.cursorignore` in the project root can be written. The write is refused if the file changed since the preview (`base_sha256`) or if the result differs from what was shown.
- **Offline estimates.** Token counting makes no network requests.
- **Labelled skeletons.** Python is parsed with the standard `ast` module. JavaScript and TypeScript go through a bracket-counting scanner, always labelled `heuristic`, and `partial` when brackets do not match. Other languages appear in the tree only.
- **Small stack.** FastAPI, Uvicorn and pathspec, plus one HTML file with no build step.

There is no session token: other programs and users on the same machine can reach the port while the server is running. Avoid running it on a shared host.

## Limitations & Roadmap

Accuracy of the `approx` mode, measured once against `o200k_base`:

| Check | Median error | 90% of samples within |
|---|---:|---:|
| Text types used to fit the weights | 2.3% | 8.2% |
| Text types left out of the fit | 4.1% | 13.7% |

- Samples were Python and JavaScript sources, JSON, lock files, logs, CSV, SQL, YAML, Markdown and Russian, Chinese, Japanese and Korean text. Unusual or very short files can be further off. Other models use other tokenizers, so even `tiktoken` mode is an approximation for them.
- The JavaScript and TypeScript scanner is not a full parser. Unusual syntax can produce incomplete signatures; files over 512 KB are skipped.
- Large repositories are capped at 50,000 files, 2 MB read per file and 512 MB in total. The panel says when a limit was reached. Larger files are extrapolated.
- Ignored folders are measured by file size, not content. The global `core.excludesFile` and `.git/info/exclude` are not read.
- Binary files count as 0 tokens.

Planned:

- `--check-budget` to fail a CI job when a project outgrows its budget
- `--skeleton` to print the project skeleton to stdout
- Export of exclusions as `permissions.deny` rules
- Optional `tree-sitter` parsing for JavaScript and TypeScript

## Development

```console
python -m pip install -e ".[dev]"
python -m pytest -q
python tests/smoke.py
```

## Versioning & Releases

Versions follow [SemVer](https://semver.org/), changes are listed in [CHANGELOG.md](CHANGELOG.md), and commit messages follow [Conventional Commits](https://www.conventionalcommits.org/). Update the version in `pyproject.toml` and `tokendiet/__init__.py`, commit, then:

```console
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin main
git push origin vX.Y.Z
```

## License

[MIT](LICENSE)
