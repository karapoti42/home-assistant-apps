# Home Assistant apps

Apps for Home Assistant OS, one folder each. Home Assistant reads this repo and builds each app on the machine it runs on.

| App | What it does | Developed in |
| --- | --- | --- |
| `netmon` | Shows every Device on the home network | `home-network-monitor` |

## Add to Home Assistant

1. Go to **Settings > Apps > Install app**.
2. In the top-right menu, select **Repositories**, enter `https://github.com/karapoti42/home-assistant-apps` and select **Add**.
3. Install the app. Leave auto-update off, so that every update waits for your approval.

Don't change the address later, even by adding a token or a branch: Home Assistant would treat every app as a new one with empty storage.

## Update an app

1. Change the app in the repo it is developed in, and raise `version` in its `config.yaml`.
2. Here, on a branch: `scripts/import-app.sh ../test1 netmon` copies the built app in, then runs the checks.
3. Open a pull request and merge it.

Home Assistant looks for updates about every 3 hours, or straight away with **Check for updates**.
