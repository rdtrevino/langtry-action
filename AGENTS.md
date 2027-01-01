# AGENTS.md

`rdtrevino/langtry-action` is the thin public GitHub Action wrapper for the open-source `langtry` CLI (MIT-licensed).
Studio rules (`C:\Studio\repos\studio-team\RULES.md` and `ROUTING.md`) outrank this file.

## Repository Constraints

- Keep this repository minimal for GitHub Actions Marketplace: do **not** add `.github/workflows/` files.
- Never copy `paid/` or `langtry_pro` code, commercial pricing figures, or secrets into this public repository.
- Never modify `LICENSE` or `.github/owner-paths.txt` without owner approval (`owner-ok` via Release Manager).
- Preserve all `action.yml` security invariants: isolated Python (`-I`), SHA-pinned third-party actions, PEP 440 pinned `langtry-version`, scoped credentials, `GITHUB_OUTPUT` newline-injection protection, and fail-closed CLI report validation.

## Local Verification Gate

Run all checks below before opening or updating a pull request (requires Python 3.11+ with PyYAML):

```sh
python -c "import yaml; d = yaml.safe_load(open('action.yml', encoding='utf-8')); assert d['name'] == 'Langtry SQL & dbt PR Verify' and 'branding' in d and 'runs' in d"
python -m unittest discover -s tests -v
git diff --check
```
