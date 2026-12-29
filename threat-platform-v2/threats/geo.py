"""Where an IP address is hosted, read from the free DB-IP Lite files (CC BY 4.0).

The files are downloaded once a month and read on this server, so no address is sent out.
"""
import gzip
import logging
import shutil
import tempfile
import threading
import time
from datetime import date, timedelta
from pathlib import Path

import maxminddb
import requests

logger = logging.getLogger(__name__)
FOLDER = Path(tempfile.gettempdir()) / 'threat-platform-geo'
RETRY_AFTER = 60 * 60
_readers = {}
_tried = {}
_lock = threading.Lock()


def _download(name, month):
    """Return the path of the file for this month, or None when it isn't published."""
    FOLDER.mkdir(exist_ok=True)
    path = FOLDER / f'dbip-{name}-lite-{month:%Y-%m}.mmdb'
    if path.exists():
        return path
    with requests.get(f'https://download.db-ip.com/free/{path.name}.gz', stream=True, timeout=30) as response:
        if response.status_code == 404:
            return None
        response.raise_for_status()
        part = path.with_suffix('.part')
        with gzip.open(response.raw) as packed, open(part, 'wb') as plain:
            shutil.copyfileobj(packed, plain, 1 << 20)
        part.replace(path)
    return path


def _load(name, today):
    this_month = today.replace(day=1)
    try:
        # A new file can take a few days to appear, so fall back to last month's.
        for month in (this_month, (this_month - timedelta(days=1)).replace(day=1)):
            path = _download(name, month)
            if path:
                _readers[name] = (this_month if month == this_month else None, maxminddb.open_database(path))
                return
    except Exception as error:
        logger.warning('Location data could not be downloaded: %s', type(error).__name__)


def _reader(name):
    """Return the open file, or None while it is being downloaded."""
    today = date.today()
    month, reader = _readers.get(name, (None, None))
    if month != today.replace(day=1):
        with _lock:
            due = time.monotonic() - _tried.get(name, -RETRY_AFTER) >= RETRY_AFTER
            if due:
                _tried[name] = time.monotonic()
        if due:
            threading.Thread(target=_load, args=(name, today), daemon=True).start()
    return reader


def prepare():
    for name in ('city', 'asn'):
        _reader(name)


def locate(address):
    """Return {'place', 'network'}. A value is None when it isn't known."""
    found = {'place': None, 'network': None}
    city, asn = _reader('city'), _reader('asn')
    if city:
        record = city.get(address) or {}
        parts = [(record.get('city') or {}).get('names', {}).get('en')]
        parts += [(item.get('names') or {}).get('en') for item in (record.get('subdivisions') or [])[:1]]
        parts.append((record.get('country') or {}).get('names', {}).get('en'))
        found['place'] = ', '.join(dict.fromkeys(part for part in parts if part)) or None
    if asn:
        record = asn.get(address) or {}
        if record.get('autonomous_system_number'):
            found['network'] = (f"AS{record['autonomous_system_number']} "
                                f"{record.get('autonomous_system_organization', '')}").strip()
    return found


def ready():
    return 'city' in _readers and 'asn' in _readers
