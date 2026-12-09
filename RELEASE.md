# Releasing falsefleur to PyPI

The build is set up and validated (`python -m build` → `twine check` → test-installed
in a clean venv). The **upload is a manual step you run** — it needs your own PyPI
API token and it publishes publicly. Claude does not upload or handle your token.

## Before you publish (one-time checks)

- **You're OK open-sourcing.** The package is AGPL-3.0: the source is public, anyone
  can `pip install falsefleur` and read/run it. (That's the intended open-core path.)
- **The name is free.** Check <https://pypi.org/project/falsefleur/> — if it 404s,
  the name is available. (If taken, change `name` in `pyproject.toml`.)
- **Accounts + token.** Create a PyPI account (and a TestPyPI one for the dry run),
  enable 2FA, then make an API token at <https://pypi.org/manage/account/token/>.
  Scope it to this project after the first upload; the first time it must be an
  account-wide token.
- Heads-up: the GitHub project URLs point at `pgoodling/falseflure` (the repo slug is
  still the old name). Rename the repo first if you want the links to match.

## Build

```powershell
python -m build
python -m twine check dist/*
```

This produces `dist/falsefleur-0.1.0-py3-none-any.whl` and
`dist/falsefleur-0.1.0.tar.gz`. `dist/` is git-ignored.

## Dry run on TestPyPI first (recommended)

```powershell
python -m twine upload --repository testpypi dist/*
```

When prompted, username is `__token__` and password is your **TestPyPI** token.
Then verify it installs from there into a throwaway venv:

```powershell
pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ falsefleur
ff --version
```

## Publish to PyPI

```powershell
python -m twine upload dist/*
```

Username `__token__`, password your **PyPI** token. Then anyone can:

```powershell
pip install falsefleur
```

## After publishing

- **A version is permanent.** PyPI will not let you re-upload `0.1.0`; you can only
  *yank* it. For any change, bump the version in **both** `pyproject.toml` and
  `src/falsefleur/__init__.py`, rebuild, and upload the new version.
- Tag the release in git to match: `git tag v0.1.0 && git push --tags`.
- Consider automating this later with a GitHub Action using PyPI Trusted Publishing
  (OIDC), so no long-lived token sits on your machine.
