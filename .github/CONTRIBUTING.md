# Contributing to Casanon

## Development setup

Use Docker for Go commands; the project uses the maintained
`casjaysdev/go:latest` toolchain image. Docker Engine and Compose are required.

- `make build` builds server and client binaries for the supported platforms.
- `make test` runs Go checks, tests, coverage, shell checks, and the Docker
  integration tier.
- Build the documentation in a disposable output directory outside the
  checkout:

  ```sh
  mkdir -p "$HOME/.local/tmp/webappsgo/casanon/runs"
  run_dir=$(mktemp -d "$HOME/.local/tmp/webappsgo/casanon/runs/casanon-docs-XXXXXX")
  trap 'rm -r -- "$run_dir"' EXIT
  docker run --rm -v "$PWD:/app:ro" -v "$run_dir:/artifacts" -w /app python:3.14-alpine sh -c 'pip install --disable-pip-version-check -r docs/requirements.txt && mkdocs build -d /artifacts/site'
  ```

Keep changes focused. Update or add tests and documentation with behavior
changes. Do not commit generated binaries, runtime data, credentials, or local
configuration.

## Branches and pull requests

Create a focused branch from `main`, make changes there, and open a pull
request against `main`. Include the reason for the change, test evidence,
documentation updates, and any compatibility or security impact. Wait for the
required CI checks and review before merging.

## Security reports

Do not open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting at
https://github.com/webappsgo/casanon/security/advisories/new.
