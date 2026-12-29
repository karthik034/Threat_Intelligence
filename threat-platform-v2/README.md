# Threat Intelligence Sharing Platform, version 2

Employees check whether a domain, IP address, web address or file hash is safe, and report threats to each other. Every check goes into a log that all employees can see. Administrators review reports, manage the blocklist and safelist, manage employees and see failed logins.

## Start it on Windows

1. Install [Python 3.10 or newer](https://www.python.org/downloads/).
2. Double-click `run.bat`. The first run installs the packages and asks you to create an administrator account.
3. Open http://127.0.0.1:8000/.

After you replace the files with a newer version, run `run.bat` again. It updates the database and adds new settings to `.env`. Your data is kept.

## Settings

Settings are in `.env`, which `run.bat` creates. Never share or commit this file. Restart the app after a change.

- Threat sources: each one is used only when its key is filled in. Without any, only the local lists and approved reports are checked. Whatever people check is sent to these services.
  - `MALTIVERSE_API_KEY`: a key from your own [Maltiverse](https://maltiverse.com/) account.
  - `VIRUSTOTAL_API_KEY`: a [VirusTotal](https://www.virustotal.com/) key. The free one allows 500 requests a day and 4 a minute, and [isn't for commercial products or most business use](https://docs.virustotal.com/docs/public-vs-premium-api).
  - `URLHAUS_AUTH_KEY`: a free key from [abuse.ch](https://auth.abuse.ch/).
- `MISP_URL` and `MISP_KEY`: your MISP server and a key for it. The key needs permission to add events if you want to share reports, and to publish if `MISP_PUBLISH` is `True`. By default, shared reports are visible only to your own organisation on that server and are not published.
- `DB_ENGINE`: `sqlite` needs no setup. For MySQL 8.0.11 or newer, create an empty database called `threat_v2`, set this to `mysql` and fill in the other `DB_` settings.

## How the risk score works

Each source gives a score from 0 (no known threats) to 100. The highest one counts, plus 5 for every other source that also found a problem.

- 70 or more: malicious
- 30 to 69: suspicious
- Below 30: safe, if at least one source has information about it
- No information, or no source answered: unverified, never safe

A blocklist entry always means malicious. A safelist entry means safe for that domain, IP address or file, but not for single pages on it.

## Bring over data from the original app

Set up version 2 first. Then start MySQL and run this from the project folder in Command Prompt:

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py import_legacy

It copies employees and logs, and only reads the original database. Employees log in with their old password once, then choose a new one. If your MySQL username isn't `root`, add `--user` and the name.

## Run the tests

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py test
