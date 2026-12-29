# Threat Intelligence Sharing Platform, version 2

Employees check whether a domain is safe to visit. Every check goes into a log that all employees can see. Administrators manage employees and see failed logins.

## Start it on Windows

1. Install [Python 3.10 or newer](https://www.python.org/downloads/).
2. Double-click `run.bat`. The first run installs the packages and asks you to create an administrator account.
3. Open http://127.0.0.1:8000/.

## Settings

Settings are in `.env`, which `run.bat` creates. Never share or commit this file. Restart the app after a change.

- `MALTIVERSE_API_KEY`: your own Maltiverse key. Without it, only the local lists are checked and other domains show as unverified.
- `DB_ENGINE`: `sqlite` needs no setup. For MySQL 8.0.11 or newer, create an empty database called `threat_v2`, set this to `mysql` and fill in the other `DB_` settings.

## Bring over data from the original app

Set up version 2 first. Then start MySQL and run this from the project folder in Command Prompt:

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py import_legacy

It copies employees and logs, and only reads the original database. Employees log in with their old password once, then choose a new one. If your MySQL username isn't `root`, add `--user` and the name.

## Run the tests

    "%LOCALAPPDATA%\threat-platform-v2\venv\Scripts\python" manage.py test
