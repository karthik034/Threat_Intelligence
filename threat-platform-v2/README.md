# Threat Intelligence Sharing Platform, version 2

A web platform for looking up domains, IP addresses, URLs and file hashes, and for sharing threat reports inside an organisation. Every lookup is recorded in an activity log. Administrators have a dashboard and manage threat feeds, report reviews, block and allow lists, users and failed sign-ins.

## Start it on Windows

1. Install [Python 3.10 or newer](https://www.python.org/downloads/).
2. Double-click `run.bat`. The first run installs the packages and asks you to create an administrator account.
3. Open http://127.0.0.1:8000/.

After you replace the files with a newer version, run `run.bat` again. It updates the database and adds new settings to `.env`. Your data is kept.

The user guide inside the app covers daily use and administration.

## Settings

Settings are in `.env`, which `run.bat` creates. Never share or commit this file. Restart the app after a change.

- Threat sources: each one is used only when its key is filled in. Without any, the threat feeds, local lists and reports are still checked. Whatever people check is sent to these services.
  - `MALTIVERSE_API_KEY`: a key from your own [Maltiverse](https://maltiverse.com/) account.
  - `VIRUSTOTAL_API_KEY`: a [VirusTotal](https://www.virustotal.com/) key. The free public API [must not be used in commercial products or services](https://docs.virustotal.com/docs/public-vs-premium-api), so commercial use needs the Premium API.
  - `URLHAUS_AUTH_KEY`: a key from [abuse.ch](https://auth.abuse.ch/). Commercial use [may require a paid subscription](https://urlhaus.abuse.ch/api/).
- `ORGANISATION_NAME`: your organisation's name, shown in the menu and on the sign-in page.
- `LIVE_DETAILS`: `True` shows live registration, DNS, certificate and hosting details with each lookup. The domain, IP address or file hash is sent to public registries, DNS, [crt.sh](https://crt.sh/) and [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), and the site is contacted to read its certificate. The path of a URL is never sent, and no page is opened. Location data comes from [DB-IP](https://db-ip.com/) (CC BY 4.0), which is downloaded once a month.
- `MISP_URL` and `MISP_KEY`: your MISP server and a key for it. The key needs permission to add events if you want to share reports, and to publish if `MISP_PUBLISH` is `True`. By default, shared reports are visible only to your own organisation on that server and are not published.
- `DB_ENGINE`: `sqlite` needs no setup. For MySQL 8.0.11 or newer, create an empty database called `threat_v2`, set this to `mysql` and fill in the other `DB_` settings.

## Find your way around

- Press Ctrl+K (Cmd+K on a Mac) on any page to look something up, open a page or find a report, a lookup, a feed or a user. You only find what your role can open.
- Open a lookup in the activity log to see its record in a side panel, with its history and a graph of what it is connected to.
- Select a column heading to sort. In the activity log you can also choose the columns, and tick rows to copy their indicators.
- The menu under your name switches between dark and light, and between normal and compact tables. The choice is kept in your browser.

The design lives in `threats/static/threats`. Colours, sizes and timings are set once, in `tokens.css`. There is no build step. [DESIGN.md](DESIGN.md) describes the colours, components and motion. The fonts are Inter and JetBrains Mono, both under the SIL Open Font License, which is included next to them.

## Look up from the browser's address bar

With a shortcut set up, people type `ti`, a space and an indicator in the address bar, and the result opens. The user guide in the app has the address to copy and the steps for Chrome, Edge, Brave and Firefox. No extension is needed. People have to be signed in.

A full address typed without the shortcut opens directly, so it isn't checked.

An administrator can set the shortcut on managed computers with a policy instead. Replace `YOUR-ADDRESS` in these examples:

- [Chrome 128 or newer](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/search_engines/site_search_policy_handler.cc), and [Brave, which supports Chromium's policies](https://support.brave.app/hc/en-us/articles/360039248271): `SiteSearchSettings`

      [{"name": "Threat Intelligence", "shortcut": "ti", "url": "https://YOUR-ADDRESS/find/?q={searchTerms}"}]

- [Firefox 139 or newer](https://firefox-admin-docs.mozilla.org/reference/policies/searchengines/): `SearchEngines`, in `policies.json`

      {"policies": {"SearchEngines": {"Add": [{"Name": "Threat Intelligence", "Alias": "ti", "Method": "GET", "URLTemplate": "https://YOUR-ADDRESS/find/?q={searchTerms}"}]}}}

- Edge: [`ManagedSearchEngines`](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/managedsearchengines) also fixes the whole list of search engines and the default one, so adding the shortcut by hand is usually better.

## Threat feeds

These public lists are downloaded once a day while the app is running, and need no key. Checks are compared with them on your own computer, so nothing people check is sent out. Turn them on or off, or add your own MISP feed or text list, on the Threat feeds page.

| Feed | Type | Terms |
|---|---|---|
| [Infoblox Threat Intelligence](https://github.com/infobloxopen/threat-intelligence) | MISP feed | CC BY 4.0 |
| [CIRCL OSINT](https://www.circl.lu/doc/misp/feed-osint/) | MISP feed | TLP:CLEAR, so sharing is allowed. CIRCL doesn't state a separate licence |
| [Botvrij.eu](https://www.botvrij.eu/) | MISP feed | Off by default. Free for commercial use, but resale is not allowed, on its own or in a larger package |
| [IPsum](https://github.com/stamparm/ipsum) | Text list | Public domain |
| IPsum watch list | Text list | Public domain. Addresses on 3 or more blocklists |
| [HaGeZi Threat Intelligence](https://github.com/hagezi/dns-blocklists) (mini), and its gambling and piracy lists | Text list | GPL-3.0. Collected from many public lists, so each counts as suspicious on its own |

To update them yourself, for example from a scheduled task, run `manage.py update_feeds` and set `AUTO_UPDATE_FEEDS=False` in `.env`.

## API

Create a key on the API access page, which also lists every request. For example:

    curl http://127.0.0.1:8000/api/v1/check -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" -d "{\"indicator\": \"example.com\"}"

The reply holds the verdict, the reasons for it and the live details.

## Run it with Docker

    docker compose up --build -d
    docker compose exec app sh start.sh createsuperuser

Then open http://127.0.0.1:8000/. The data is kept in a Docker volume. To use your own settings, copy `.env.example` to `.env` first.

## Put it online with Railway

You need a [Railway](https://railway.com/) account. See its [plans and prices](https://docs.railway.com/pricing/plans).

1. Create a new project and add a PostgreSQL database.
2. Add a service from this GitHub repository. In its settings, set the branch to `threat-platform-v2`, the root directory to `/threat-platform-v2` and the health check path to `/health/`.
3. Add these variables to the service:
   - `DATABASE_URL`: `${{Postgres.DATABASE_URL}}`
   - `ADMIN_PASSWORD`: a strong temporary password. The username is `admin` unless you set `ADMIN_USERNAME`.
   - `ORGANISATION_NAME`: optional
4. Deploy, then generate a domain under Settings, Networking.
5. Sign in and choose a new password. Then remove `ADMIN_PASSWORD`.

HTTPS, the secret key and the address settings are set up automatically. The `render.yaml` file at the top of the repository does the same for [Render](https://render.com/docs/infrastructure-as-code).

## How the risk score works

Each source gives a score from 0 (no known threats) to 100. The highest one counts, plus 5 for every other source that also found a problem.

- 70 or more: malicious
- 30 to 69: suspicious
- Below 30: safe, if at least one source has information about it. This is shown as 5, because nothing online is free of risk

When no source knows an indicator, the platform works out the risk from the live details: the age of the domain, its certificate, its hosting, copied brand names and more. Each reason is shown.

- Suspicious (50 to 65): the warning signs add up. Analysis alone never says malicious, unless CIRCL lists the file as malware.
- Low risk (5 to 29): no serious warning signs, and enough evidence, such as an established domain with a working address.
- Caution (30 to 45): not enough evidence either way. This is also the answer for a file hash that nobody recognises, because a hash says nothing about what a file does.

A blocklist entry always means malicious. An allowlist entry means safe for that domain, IP address or file, but not for single pages on it.

## Bring over data from the original app

Set up version 2 first. Then start MySQL and run this from the project folder in Command Prompt:

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py import_legacy

It copies employees and logs, and only reads the original database. Employees log in with their old password once, then choose a new one. If your MySQL username isn't `root`, add `--user` and the name.

## Run the tests

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py test
