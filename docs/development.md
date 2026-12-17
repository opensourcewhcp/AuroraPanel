# Development

## Run it locally

```bash
# Linux / macOS / Pi
./run.sh

# Windows
run.bat
```

Then open **http://localhost:8088** (dev). On the first run you'll create your
admin username + password.

The scripts create a `.venv`, install `requirements.txt`, and start Uvicorn.

## Tests

Tests live in `tests/` in the GitHub repository, not in the release zip (pytest, with a coverage report). They use a throwaway login, config and
File Manager folder, and only call read-only pages, so they never change your Pi.

| Where | Command | What it checks |
|---|---|---|
| On a Pi (recommended) | `sudo bash tests/run.sh` | Everything, against the real system: every page loads without crashing, login and sessions, File Manager safety, Apache site rules |
| Any computer | `pip install -r requirements-dev.txt && python -m pytest` | Same, minus the Linux-only parts (skipped on Windows/macOS) |
| GitHub | automatic on every push | Same suite on Ubuntu; the coverage report is attached to each run |

Open `htmlcov/index.html` afterwards to see which lines the tests reached. Run one area with
`-k`, e.g. `sudo bash tests/run.sh -k sites`.

## Project layout

```
AuroraPanel/
├─ backend/       # FastAPI app: app.py has the routes, the other modules each cover one area (mail.py, sites.py, ...)
├─ frontend/      # index.html, css/, js/ and i18n/: static files, no build step
├─ tests/         # pytest suite
├─ tools/i18n/    # translation sources
├─ docs/          # these guides
├─ install.sh     # installer, repair, uninstall
└─ run.sh / run.bat
```
