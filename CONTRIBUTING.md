# Contributing

Thanks for your interest in AuroraPanel.

## Bugs and ideas

Open an issue and pick the matching form. For a bug, include the AuroraPanel version, the device and operating
system, what you did, and what happened. Remove passwords, tokens and public IP addresses from logs first.

Security problems should be reported privately. See [SECURITY.md](SECURITY.md).

## Pull requests

1. For anything larger than a small fix, open an issue first so we can agree on the approach.
2. Keep each pull request to one change.
3. Run the tests: `pip install -r requirements-dev.txt && python -m pytest`.
4. Say what you tested it on.

[Development](docs/development.md) explains how to run the panel from source. The backend is Python (FastAPI) and
the frontend is plain JavaScript with no build step, so please don't add a framework or a bundler.

By contributing you agree that your work is released under the [MIT License](LICENSE).
