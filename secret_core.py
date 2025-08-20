
from __future__ import annotations

import base64
import datetime as dt
import os
import sqlite3
from dataclasses import dataclass
from typing import Optional, Tuple
# Crypto (requires "cryptography")
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets as pysecrets

DB_DEFAULT = os.environ.get("SECRET_MANAGER_DB", "secrets.db")
SCHEMA_VERSION = 1


def now_iso() -> str:
    return dt.datetime.utcnow().replace(tzinfo=dt.timezone.utc).isoformat()


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


@dataclass
class CryptoContext:
    key: bytes
    salt: bytes


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit key using scrypt."""
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    nonce = pysecrets.token_bytes(12)  # 96-bit nonce for AES-GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)


class Store:
    def __init__(self, path: str = DB_DEFAULT):
        self.path = path
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.execute("PRAGMA journal_mode = WAL;")

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def init(self, passphrase: str):
        cur = self.conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                version INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                created_at TEXT NOT NULL,
                deleted_at TEXT,
                UNIQUE(name, version)
            );
            """
        )
        cur.execute("SELECT v FROM meta WHERE k='salt'")
        row = cur.fetchone()
        if row:
            return False  # already initialized
        salt = pysecrets.token_bytes(16)
        cur.execute("INSERT INTO meta(k, v) VALUES('salt', ?)", (b64e(salt),))
        cur.execute("INSERT INTO meta(k, v) VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
        self.conn.commit()
        _ = derive_key(passphrase, salt)
        return True

    def load_crypto(self, passphrase: str) -> CryptoContext:
        cur = self.conn.cursor()
        cur.execute("SELECT v FROM meta WHERE k='salt'")
        row = cur.fetchone()
        if not row:
            raise RuntimeError("Store not initialized. Run init first.")
        salt = b64d(row[0])
        key = derive_key(passphrase, salt)
        return CryptoContext(key=key, salt=salt)

    def next_version(self, name: str) -> int:
        cur = self.conn.cursor()
        cur.execute("SELECT MAX(version) FROM secrets WHERE name=?", (name,))
        maxv = cur.fetchone()[0]
        return 1 if maxv is None else maxv + 1

    def put(self, ctx: CryptoContext, name: str, plaintext: bytes, version: Optional[int] = None) -> int:
        if version is None:
            version = self.next_version(name)
        nonce, ct = encrypt(ctx.key, plaintext)
        cur = self.conn.cursor()
        cur.execute(
            """
            INSERT INTO secrets(name, version, nonce, ciphertext, created_at, deleted_at)
            VALUES(?,?,?,?,?,NULL)
            """,
            (name, version, b64e(nonce), b64e(ct), now_iso()),
        )
        self.conn.commit()
        return version

    def get(self, ctx: CryptoContext, name: str, version: Optional[int]) -> bytes:
        cur = self.conn.cursor()
        if version is None:
            cur.execute(
                """
                SELECT nonce, ciphertext FROM secrets
                WHERE name=? AND deleted_at IS NULL
                ORDER BY version DESC LIMIT 1
                """,
                (name,),
            )
        else:
            cur.execute(
                "SELECT nonce, ciphertext FROM secrets WHERE name=? AND version=? AND deleted_at IS NULL",
                (name, version),
            )
        row = cur.fetchone()
        if not row:
            raise KeyError("Secret not found (or deleted).")
        nonce, ct = b64d(row[0]), b64d(row[1])
        return decrypt(ctx.key, nonce, ct)

    def list(self):
        cur = self.conn.cursor()
        cur.execute(
            """
            SELECT name, MAX(version) as latest, 
                   COUNT(*) FILTER (WHERE deleted_at IS NULL) as active_versions
            FROM secrets
            GROUP BY name
            ORDER BY name
            """
        )
        return cur.fetchall()

    def versions(self, name: str):
        cur = self.conn.cursor()
        cur.execute(
            "SELECT version, created_at, deleted_at FROM secrets WHERE name=? ORDER BY version",
            (name,),
        )
        return cur.fetchall()

    def delete(self, name: str, version: Optional[int]):
        cur = self.conn.cursor()
        if version is None:
            cur.execute(
                """
                UPDATE secrets SET deleted_at=?
                WHERE id IN (
                  SELECT id FROM secrets WHERE name=? AND deleted_at IS NULL
                  ORDER BY version DESC LIMIT 1
                )
                """,
                (now_iso(), name),
            )
        else:
            cur.execute(
                "UPDATE secrets SET deleted_at=? WHERE name=? AND version=? AND deleted_at IS NULL",
                (now_iso(), name, version),
            )
        changed = cur.rowcount
        if changed > 0:
            self.conn.commit()
        return changed

    def rotate_key(self, old_pass: str, new_pass: str):
        """Re-encrypt every row with a new key derived from a new passphrase."""
        ctx_old = self.load_crypto(old_pass)
        new_salt = pysecrets.token_bytes(16)
        new_key = derive_key(new_pass, new_salt)

        cur = self.conn.cursor()
        cur.execute("SELECT id, nonce, ciphertext FROM secrets")
        rows = cur.fetchall()
        updates = []
        for _id, nonce_b64, ct_b64 in rows:
            pt = decrypt(ctx_old.key, b64d(nonce_b64), b64d(ct_b64))
            new_nonce, new_ct = encrypt(new_key, pt)
            updates.append((_id, b64e(new_nonce), b64e(new_ct)))
        with self.conn:
            for _id, nn, nct in updates:
                self.conn.execute(
                    "UPDATE secrets SET nonce=?, ciphertext=? WHERE id=?",
                    (nn, nct, _id),
                )
            self.conn.execute("UPDATE meta SET v=? WHERE k='salt'", (b64e(new_salt),))
        return True
