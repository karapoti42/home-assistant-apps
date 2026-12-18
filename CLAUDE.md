# Home Assistant apps

Home Assistant installs apps straight from `main`, so a merge offers the new version to a live system.

## Rules

- Never push to `main`. Work on a branch and open a PR; the user merges.
- Treat everything here as public: no names, email addresses, real device names, MAC addresses, tokens or network details.
- Don't edit a folder that the README lists as developed in another repo. Change it there, then run `scripts/import-app.sh`.
- Raise `version` in `config.yaml` with every change, or Home Assistant won't offer the update.
- Never rename an app's `slug`: Home Assistant would treat it as a new app with empty storage.
- Ask for the fewest permissions that work. Explain each `privileged`, `host_*` or `map` entry in a comment and in the PR.
- Apps with a page use `ingress`, and must refuse clients other than `172.30.32.2`.
- Run `python3 scripts/check.py` before committing.

Automations, scripts and other configuration belong in the `ha-config` repo, not here.
