# SPDX-License-Identifier: GPL-3.0-or-later
"""Remembered backup passphrases, in the Secret Service keyring with expiry.

The Secret Service has no expiry of its own, so each item carries an
``expires`` attribute (Unix time, ``0`` = never) and the agent deletes stale
items on lookup and on a timer. "Until logout" uses the keyring's in-memory
*session* collection, which is dropped when the session ends. Items are
keyed by the drive's stable id (pool GUID or LUKS UUID), never by device
path.
"""

from __future__ import annotations

import logging
import time

import gi

gi.require_version('Secret', '1')
from gi.repository import Secret  # noqa: E402

log = logging.getLogger(__name__)

SCHEMA = Secret.Schema.new(
    'io.github.un1tz3r0.SystemdCryptAutomount.Passphrase', Secret.SchemaFlags.NONE,
    {'drive': Secret.SchemaAttributeType.STRING, 'expires': Secret.SchemaAttributeType.STRING})

#: (key, label, seconds); None = don't store, 0 = until logout, -1 = forever
DURATIONS = [
    ('never', "Don't Remember", None),
    ('session', 'Until Logout', 0),
    ('hour', 'For 1 Hour', 3600),
    ('day', 'For 1 Day', 86400),
    ('week', 'For 1 Week', 7 * 86400),
    ('forever', 'Forever', -1),
]


class PassphraseStore:
    def __init__(self):
        self._memory: dict[str, tuple[str, float]] = {}  # fallback if the keyring is unavailable

    def store(self, drive: str, label: str, passphrase: str, duration: str):
        seconds = dict((k, s) for k, _l, s in DURATIONS)[duration]
        self.forget(drive)
        if seconds is None:
            return
        expires = 0 if seconds <= 0 else int(time.time() + seconds)
        collection = Secret.COLLECTION_SESSION if seconds == 0 else Secret.COLLECTION_DEFAULT
        try:
            Secret.password_store_sync(SCHEMA, {'drive': drive, 'expires': str(expires)}, collection,
                                       f'Backup drive passphrase: {label}', passphrase, None)
        except Exception as e:  # noqa: BLE001  (no keyring daemon, locked and dismissed, ...)
            log.warning('keyring unavailable, remembering in memory only: %s', e)
            self._memory[drive] = (passphrase, expires or float('inf'))

    def lookup(self, drive: str) -> str | None:
        if drive in self._memory:
            pp, exp = self._memory[drive]
            if exp > time.time():
                return pp
            del self._memory[drive]
        try:
            items = Secret.password_search_sync(
                SCHEMA, {'drive': drive},
                Secret.SearchFlags.ALL | Secret.SearchFlags.UNLOCK | Secret.SearchFlags.LOAD_SECRETS, None)
        except Exception as e:  # noqa: BLE001
            log.warning('keyring lookup failed: %s', e)
            return None
        now = time.time()
        for item in items:
            if _expired(item, now):
                _delete(item)
                continue
            secret = item.retrieve_secret_sync(None)
            if secret:
                return secret.get_text()
        return None

    def forget(self, drive: str):
        self._memory.pop(drive, None)
        try:
            Secret.password_clear_sync(SCHEMA, {'drive': drive}, None)
        except Exception:  # noqa: BLE001
            pass

    def purge_expired(self) -> int:
        try:
            items = Secret.password_search_sync(SCHEMA, {}, Secret.SearchFlags.ALL, None)
        except Exception:  # noqa: BLE001
            return 0
        now, n = time.time(), 0
        for item in items:
            if _expired(item, now):
                _delete(item)
                n += 1
        return n


def _expired(item, now) -> bool:
    try:
        exp = int(item.get_attributes().get('expires', '0'))
    except ValueError:
        return False
    return exp != 0 and exp < now


def _delete(item):
    attrs = {k: v for k, v in item.get_attributes().items() if k in ('drive', 'expires')}
    try:
        Secret.password_clear_sync(SCHEMA, attrs, None)
    except Exception:  # noqa: BLE001
        pass
