"""Penyimpanan data META.PORTAL versi web (diperkeras)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

try:                      # Linux / macOS (PythonAnywhere)
    import fcntl
except ImportError:       # Windows
    fcntl = None
    try:
        import msvcrt
    except ImportError:
        msvcrt = None

USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
ROOM_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
RESERVED_USERNAMES = {"admin", "administrator", "root", "system", "moderator", "staff", "guest", "support"}
MIN_PASSWORD_LEN, MAX_PASSWORD_LEN = 6, 128
NEW_ITER = 600_000        # rekomendasi OWASP untuk PBKDF2-HMAC-SHA256
LEGACY_ITER = 120_000     # akun lama yang belum punya field "iter"
_DUMMY_SALT = os.urandom(16)


class StoreError(Exception):
    """Berkas data tidak bisa dibaca dengan aman (rusak / tidak bisa diakses)."""


# ----------------------------------------------------------------------------- berkas
_THREAD_LOCKS: dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


@contextmanager
def _file_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    with _THREAD_LOCKS_GUARD:
        tlock = _THREAD_LOCKS.setdefault(str(lock_path), threading.RLock())
    with tlock:
        fh = None
        locked = False
        try:
            fh = open(lock_path, "a+")
            fh.seek(0)
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                locked = True
        except OSError:
            pass
        try:
            yield
        finally:
            if fh is not None:
                try:
                    if locked and fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    elif locked and msvcrt is not None:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                fh.close()


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class _JsonStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.data: dict = self._load()

    def _load(self) -> dict:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except OSError as e:
            raise StoreError(f"Tidak bisa membaca {self.path.name}") from e
        try:
            data = json.loads(raw)
        except ValueError as e:
            raise StoreError(f"{self.path.name} rusak (JSON tidak valid); tidak ditimpa") from e
        if not isinstance(data, dict):
            raise StoreError(f"{self.path.name} berformat tidak dikenal")
        return data

    @contextmanager
    def _locked(self):
        with _file_lock(self.path):
            self.data = self._load()
            yield

    def _commit(self, ok_msg: str = "Berhasil disimpan.") -> tuple[bool, str]:
        try:
            _atomic_write(self.path, json.dumps(self.data, indent=2, ensure_ascii=False))
            return True, ok_msg
        except OSError:
            return False, "Gagal menyimpan data."


# ----------------------------------------------------------------------------- akun
def _hash(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


class UserStore(_JsonStore):
    @property
    def users(self) -> dict:
        return self.data

    @staticmethod
    def _pw_ok(pwd: str) -> bool:
        return MIN_PASSWORD_LEN <= len(pwd) <= MAX_PASSWORD_LEN

    def register(self, username: str, email: str, password: str, favorite_team: str = "None") -> tuple[bool, str]:
        username, email = username.strip(), email.strip()
        if not USERNAME_RE.fullmatch(username):
            return False, "Username 3-20 karakter: hanya huruf, angka, dan underscore."
        if username.lower() in RESERVED_USERNAMES:
            return False, "Username tersebut tidak tersedia."
        if not EMAIL_RE.fullmatch(email) or len(email) > 254:
            return False, "Format email tidak valid."
        if not self._pw_ok(password):
            return False, f"Password harus {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} karakter."
        salt = os.urandom(16)
        digest = _hash(password, salt, NEW_ITER)
        key = username.lower()
        with self._locked():
            if key in self.data or any(u.get("email", "").lower() == email.lower() for u in self.data.values()):
                return False, "Username atau email sudah terdaftar."
            self.data[key] = {
                "username": username, "email": email, "salt": salt.hex(), "hash": digest, "iter": NEW_ITER,
                "favorite_team": favorite_team, "role": "member",
                "created_at": datetime.now().strftime("%d %b %Y"),
            }
            return self._commit("Akun berhasil dibuat.")

    def _verify(self, user: dict, password: str) -> bool:
        if not self._pw_ok_len(password):
            return False
        it = int(user.get("iter", LEGACY_ITER))
        return hmac.compare_digest(user["hash"], _hash(password, bytes.fromhex(user["salt"]), it))

    @staticmethod
    def _pw_ok_len(pwd: str) -> bool:
        return 0 < len(pwd) <= MAX_PASSWORD_LEN

    def authenticate(self, username: str, password: str) -> bool:
        key = username.strip().lower()
        user = self.data.get(key)
        if user is None or not self._pw_ok_len(password):
            _hash(password[:MAX_PASSWORD_LEN] or "x", _DUMMY_SALT, NEW_ITER)
            return False
        ok = self._verify(user, password)
        if ok and int(user.get("iter", LEGACY_ITER)) < NEW_ITER:
            self._upgrade(key, password, user["hash"])
        return ok

    def _upgrade(self, key: str, password: str, old_hash: str) -> None:
        try:
            with self._locked():
                user = self.data.get(key)
                if not user or user["hash"] != old_hash:
                    return
                user["hash"] = _hash(password, bytes.fromhex(user["salt"]), NEW_ITER)
                user["iter"] = NEW_ITER
                self._commit()
        except StoreError:
            pass

    def get_user(self, username: str) -> dict | None:
        user = self.data.get(username.strip().lower())
        if not user:
            return None
        return {"username": user["username"], "email": user.get("email", ""),
                "favorite_team": user.get("favorite_team", "None"),
                "role": user.get("role", "member"),
                "created_at": user.get("created_at", "")}

    def get_role(self, username: str | None) -> str:
        if not username:
            return "guest"
        user = self.data.get(username.strip().lower())
        if not user:
            return "guest"
        return str(user.get("role", "member")).lower()

    def is_admin(self, username: str | None) -> bool:
        return self.get_role(username) == "admin"

    def set_role(self, username: str, role: str) -> tuple[bool, str]:
        role = role.strip().lower()
        if role not in ("admin", "member"):
            return False, "Role tidak valid."
        key = username.strip().lower()
        with self._locked():
            if key not in self.data:
                return False, "Pengguna tidak ditemukan."
            self.data[key]["role"] = role
            return self._commit(f"Role {self.data[key]['username']} diubah menjadi {role}.")

    def create_or_promote_admin(self, username: str, email: str, password: str) -> tuple[bool, str]:
        username, email = username.strip(), email.strip()
        if not USERNAME_RE.fullmatch(username):
            return False, "Username 3-20 karakter: hanya huruf, angka, dan underscore."
        if not EMAIL_RE.fullmatch(email) or len(email) > 254:
            return False, "Format email tidak valid."
        if not self._pw_ok(password):
            return False, f"Password harus {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} karakter."
        key = username.lower()
        salt = os.urandom(16)
        digest = _hash(password, salt, NEW_ITER)
        with self._locked():
            if key in self.data:
                self.data[key]["role"] = "admin"
                self.data[key]["email"] = email or self.data[key].get("email", "")
                self.data[key].update(salt=salt.hex(), hash=digest, iter=NEW_ITER)
                return self._commit(f"Akun '{self.data[key]['username']}' diperbarui menjadi admin.")
            if any(u.get("email", "").lower() == email.lower() for u in self.data.values()):
                return False, "Email sudah dipakai oleh akun lain."
            self.data[key] = {
                "username": username, "email": email, "salt": salt.hex(), "hash": digest, "iter": NEW_ITER,
                "favorite_team": "None", "role": "admin",
                "created_at": datetime.now().strftime("%d %b %Y"),
            }
            return self._commit(f"Akun admin '{username}' berhasil dibuat.")

    def update_profile(self, username: str, email: str, favorite_team: str) -> tuple[bool, str]:
        key, email = username.strip().lower(), email.strip()
        if not EMAIL_RE.fullmatch(email) or len(email) > 254:
            return False, "Format email tidak valid."
        with self._locked():
            if key not in self.data:
                return False, "Pengguna tidak ditemukan."
            for k, u in self.data.items():
                if k != key and u.get("email", "").lower() == email.lower():
                    return False, "Email sudah dipakai oleh akun lain."
            self.data[key]["email"] = email
            self.data[key]["favorite_team"] = favorite_team
            return self._commit("Profil berhasil diperbarui.")

    def change_password(self, username: str, old_pwd: str, new_pwd: str) -> tuple[bool, str]:
        key = username.strip().lower()
        user = self.data.get(key)
        if not user:
            return False, "Pengguna tidak ditemukan."
        if not self._verify(user, old_pwd):
            return False, "Password saat ini salah."
        if not self._pw_ok(new_pwd):
            return False, f"Password baru harus {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} karakter."
        if old_pwd == new_pwd:
            return False, "Password baru tidak boleh sama dengan password lama."
        old_hash = user["hash"]
        salt = os.urandom(16)
        digest = _hash(new_pwd, salt, NEW_ITER)
        with self._locked():
            user = self.data.get(key)
            if not user or user["hash"] != old_hash:
                return False, "Data akun berubah, silakan ulangi."
            user.update(salt=salt.hex(), hash=digest, iter=NEW_ITER)
            return self._commit("Password berhasil diperbarui.")


# ----------------------------------------------------------------------------- pesan
class MessageStore(_JsonStore):
    @staticmethod
    def _defaults(username: str) -> list[dict]:
        now = datetime.now().strftime("%d %b %Y, %H:%M")
        mk = lambda sender, title, body, date, read, cat: {
            "id": uuid.uuid4().hex[:8], "sender": sender, "title": title, "body": body,
            "date": date, "read": read, "category": cat}
        return [
            mk("Sistem META.PORTAL", "Selamat Datang di META.PORTAL!",
               f"Halo {username}, selamat datang di META.PORTAL! Di sini kamu bisa memantau jadwal pertandingan "
               "esports, membaca berita terbaru, dan mengelola profil akunmu.", now, False, "System"),
            mk("Turnamen Hub", "Pengingat: Jadwal Match VCT Mendatang",
               "Pertandingan seru antara Paper Rex dan NRG akan segera berlangsung akhir pekan ini. "
               "Jangan lewatkan siaran langsung dan dukung tim favoritmu!", now, False, "Match"),
            mk("Komunitas Esports", "Tips Keamanan Akun",
               "Pastikan kamu menggunakan password yang kuat dan mengupdate tim favorit di tab profil untuk "
               "mendapatkan berita yang sesuai.", "30 Oct 2026, 14:20", True, "Security"),
        ]

    def get_messages(self, username: str) -> list[dict]:
        key = username.strip().lower()
        with self._locked():
            if key not in self.data:
                self.data[key] = self._defaults(username)
                self._commit()
            return [dict(m) for m in self.data[key]]

    def get_unread_count(self, username: str) -> int:
        return sum(1 for m in self.get_messages(username) if not m.get("read"))

    def set_read(self, username: str, msg_id: str, read: bool) -> bool:
        self.get_messages(username)
        with self._locked():
            for m in self.data.get(username.strip().lower(), []):
                if m.get("id") == msg_id:
                    m["read"] = bool(read)
                    return self._commit()[0]
        return False

    def mark_all_as_read(self, username: str) -> bool:
        self.get_messages(username)
        with self._locked():
            for m in self.data.get(username.strip().lower(), []):
                m["read"] = True
            return self._commit()[0]

    def delete_message(self, username: str, msg_id: str) -> bool:
        key = username.strip().lower()
        with self._locked():
            before = self.data.get(key, [])
            after = [m for m in before if m.get("id") != msg_id]
            if len(after) == len(before):
                return False
            self.data[key] = after
            return self._commit()[0]


# ----------------------------------------------------------------------------- forum & pickem
class ForumStore(_JsonStore):
    @staticmethod
    def _defaults() -> list[dict]:
        return [
            {
                "id": "th-1",
                "title": "Prx train?",
                "author": "Syctiz",
                "replies_count": 4,
                "comments": [
                    {"author": "Pelix", "text": "We are going choo choo", "time": "8 Minutes ago"},
                    {"author": "MARS", "text": "nahh the trains stop here", "time": "6 Minutes ago"},
                    {"author": "Hakari", "text": "Ofc, prx are fraud", "time": "4 Minutes ago", "reply_to": "MARS"},
                    {"author": "oseano", "text": "WE WILL DESTORY EVERYBODY ELSE, WE WILL DESTROY LONDON", "time": "5 Minutes ago"}
                ]
            },
            {
                "id": "th-2",
                "title": "Will EMEA be fraud?",
                "author": "Kazuma",
                "replies_count": 18,
                "comments": [
                    {"author": "Connor", "text": "Fnatic will carry the whole region as usual.", "time": "15 Minutes ago"}
                ]
            },
            {
                "id": "th-3",
                "title": "CHINA NUMBER 1 WE WILL TAKE OVER THE WORLD!!!",
                "author": "maRs",
                "replies_count": 25,
                "comments": [
                    {"author": "EDG_Fan", "text": "EDG and BLG are taking it all this year!", "time": "20 Minutes ago"}
                ]
            },
            {
                "id": "th-4",
                "title": "Will C9 miracle continues?",
                "author": "Linardeeeeeese",
                "replies_count": 9,
                "comments": [
                    {"author": "NA_Hope", "text": "Believe in the boys in blue!", "time": "30 Minutes ago"}
                ]
            },
            {
                "id": "th-5",
                "title": "This is the most boring masters ever..",
                "author": "Shield",
                "replies_count": 34,
                "comments": [
                    {"author": "ValorantEnthusiast", "text": "Wait until playoffs start, Swiss stage is just warming up.", "time": "1 hour ago"}
                ]
            },
            {
                "id": "th-6",
                "title": "RRQ slams all teams",
                "author": "cmaEv0s",
                "replies_count": 40,
                "comments": [
                    {"author": "KingRRQ", "text": "Pacific supremacy is inevitable.", "time": "2 hours ago"}
                ]
            },
            {
                "id": "th-7",
                "title": "Hi",
                "author": "oseano",
                "replies_count": 3,
                "comments": [
                    {"author": "Admin", "text": "Welcome to META.PORTAL community forum!", "time": "3 hours ago"}
                ]
            }
        ]

    def _ensure_threads(self):
        if "threads" not in self.data:
            self.data["threads"] = self._defaults()
            self._commit()

    def get_all(self, query: str = "") -> list[dict]:
        with self._locked():
            self._ensure_threads()
            threads = self.data.get("threads", [])
            if not query:
                return list(threads)
            q = query.lower()
            return [t for t in threads if q in t["title"].lower() or q in t["author"].lower()]

    def get_thread(self, thread_id: str) -> dict | None:
        with self._locked():
            self._ensure_threads()
            for t in self.data.get("threads", []):
                if t["id"] == thread_id:
                    return dict(t)
            return None

    def create_thread(self, title: str, content: str, author: str) -> dict:
        t_id = f"th-{uuid.uuid4().hex[:6]}"
        with self._locked():
            self._ensure_threads()
            new_th = {
                "id": t_id,
                "title": title.strip()[:100],
                "author": author.strip()[:30] or "Guest",
                "replies_count": 1 if content.strip() else 0,
                "comments": [
                    {"author": author.strip()[:30] or "Guest", "text": content.strip()[:1000], "time": "Just now"}
                ] if content.strip() else []
            }
            self.data["threads"].insert(0, new_th)
            self._commit()
            return new_th

    def add_comment(self, thread_id: str, author: str, text: str) -> bool:
        with self._locked():
            self._ensure_threads()
            for t in self.data.get("threads", []):
                if t["id"] == thread_id:
                    t["comments"].append({
                        "author": author.strip()[:30] or "Guest",
                        "text": text.strip()[:1000],
                        "time": "Just now"
                    })
                    t["replies_count"] = len(t["comments"])
                    self._commit()
                    return True
            return False

    def update_thread(self, thread_id: str, title: str, content: str | None = None) -> tuple[bool, str]:
        title_clean = (title or "").strip()[:100]
        if not title_clean:
            return False, "Judul thread wajib diisi."
        with self._locked():
            self._ensure_threads()
            for t in self.data.get("threads", []):
                if t["id"] == thread_id:
                    t["title"] = title_clean
                    if content is not None and t.get("comments"):
                        t["comments"][0]["text"] = content.strip()[:1000]
                    elif content is not None and content.strip():
                        t["comments"].append({
                            "author": t.get("author", "Admin"),
                            "text": content.strip()[:1000],
                            "time": "Edited"
                        })
                        t["replies_count"] = len(t["comments"])
                    return self._commit("Thread berhasil diperbarui.")
            return False, "Thread diskusi tidak ditemukan."

    def delete_thread(self, thread_id: str) -> tuple[bool, str]:
        with self._locked():
            self._ensure_threads()
            threads = self.data.get("threads", [])
            new_threads = [t for t in threads if t["id"] != thread_id]
            if len(new_threads) == len(threads):
                return False, "Thread diskusi tidak ditemukan."
            self.data["threads"] = new_threads
            return self._commit("Thread berhasil dihapus.")

    def delete_comment(self, thread_id: str, comment_index: int) -> tuple[bool, str]:
        with self._locked():
            self._ensure_threads()
            for t in self.data.get("threads", []):
                if t["id"] == thread_id:
                    comments = t.get("comments", [])
                    if not (0 <= comment_index < len(comments)):
                        return False, "Komentar tidak ditemukan."
                    comments.pop(comment_index)
                    t["replies_count"] = len(comments)
                    return self._commit("Komentar berhasil dihapus.")
            return False, "Thread diskusi tidak ditemukan."


class PickemStore(_JsonStore):
    def get_user_pickem(self, username: str) -> dict:
        key = username.strip().lower()
        with self._locked():
            return dict(self.data.get(key, {}))

    def save_user_pickem(self, username: str, picks: dict):
        key = username.strip().lower()
        with self._locked():
            self.data[key] = {
                "picks": picks,
                "saved_at": datetime.now().strftime("%d %b %Y, %H:%M"),
                "score": 300
            }
            self._commit()


# ----------------------------------------------------------------------------- live chat (per match room)
class LiveChatStore(_JsonStore):
    DEFAULT_ROOM = "blg-vs-tl"

    @staticmethod
    def _normalize_room(match_id: str | None) -> str:
        if not match_id:
            return LiveChatStore.DEFAULT_ROOM
        cleaned = match_id.strip().lower()
        if ROOM_ID_RE.fullmatch(cleaned):
            return cleaned
        return LiveChatStore.DEFAULT_ROOM

    @staticmethod
    def _defaults(room_id: str) -> list[dict]:
        if room_id == LiveChatStore.DEFAULT_ROOM:
            return [
                {"id": "cmsg-1", "sender": "Connor", "msg": "When does Sentinel plays?", "time": "18:30"},
                {"id": "cmsg-2", "sender": "Ikuyo Kita", "msg": "Can't wait for BLG stomp TL", "time": "18:31"},
                {"id": "cmsg-3", "sender": "Goldship", "msg": "hey guys", "time": "18:32"},
                {"id": "cmsg-4", "sender": "Gigguk", "msg": "What's your pred goldship?", "time": "18:33"},
                {"id": "cmsg-5", "sender": "Kazuma", "msg": "is it just us in here?", "time": "18:34"},
            ]
        return [
            {
                "id": f"cmsg-{uuid.uuid4().hex[:8]}",
                "sender": "META Bot",
                "msg": f"Selamat datang di Live Match Chat ({room_id.upper()})!",
                "time": datetime.now().strftime("%H:%M"),
            }
        ]

    def _ensure_room(self, room_id: str) -> list[dict]:
        dirty = False
        if not isinstance(self.data.get("rooms"), dict):
            self.data["rooms"] = {}
            dirty = True

        # Migrasi otomatis jika masih ada struktur lama self.data["messages"]
        if isinstance(self.data.get("messages"), list):
            legacy_msgs = self.data.pop("messages")
            if legacy_msgs and self.DEFAULT_ROOM not in self.data["rooms"]:
                self.data["rooms"][self.DEFAULT_ROOM] = legacy_msgs
            dirty = True

        if room_id not in self.data["rooms"] or not isinstance(self.data["rooms"][room_id], list):
            self.data["rooms"][room_id] = self._defaults(room_id)
            dirty = True

        if dirty:
            self._commit()
        return self.data["rooms"][room_id]

    def get_messages(self, match_id: str | None = None, since_id: str | None = None, limit: int = 100) -> list[dict]:
        room_id = self._normalize_room(match_id)
        with self._locked():
            msgs = self._ensure_room(room_id)
            if not since_id:
                return [dict(m) for m in msgs[-limit:]]
            idx = -1
            for i, m in enumerate(msgs):
                if m.get("id") == since_id:
                    idx = i
            if idx != -1:
                return [dict(m) for m in msgs[idx + 1:]]
            return [dict(m) for m in msgs[-limit:]]

    def add_message(self, sender: str, msg: str, match_id: str | None = None) -> dict:
        room_id = self._normalize_room(match_id)
        text_clean = msg.strip()[:300]
        if not text_clean:
            raise ValueError("Pesan tidak boleh kosong.")
        now_str = datetime.now().strftime("%H:%M")
        msg_id = f"cmsg-{uuid.uuid4().hex[:8]}"
        new_msg = {
            "id": msg_id,
            "sender": sender.strip()[:30] or "Guest",
            "msg": text_clean,
            "time": now_str,
        }
        with self._locked():
            msgs = self._ensure_room(room_id)
            msgs.append(new_msg)
            if len(msgs) > 500:
                self.data["rooms"][room_id] = msgs[-500:]
            self._commit()
            return dict(new_msg)


# ----------------------------------------------------------------------------- admin / CMS stores
def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").strip().lower()).strip("-")
    return s[:60] or f"item-{uuid.uuid4().hex[:6]}"


def _safe_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    if u.startswith(("https://", "http://")):
        return u[:300]
    return ""


TOURNAMENT_STATUSES = ("live", "upcoming", "active", "done")


class TournamentStore(_JsonStore):
    def _ensure(self) -> dict:
        if "items" not in self.data or not isinstance(self.data["items"], dict):
            self.data["items"] = {}
        return self.data["items"]

    def seed_if_empty(self, defaults: list[dict]) -> None:
        with self._locked():
            items = self._ensure()
            if items:
                return
            for i, d in enumerate(defaults, start=1):
                tid = str(d.get("id") or f"t-{i}")
                items[tid] = {
                    "id": tid,
                    "num": i,
                    "name": str(d.get("name", "")).strip(),
                    "organizer": str(d.get("organizer", "Riot Games")).strip() or "Riot Games",
                    "status": str(d.get("status", "upcoming")).lower(),
                    "date_range": str(d.get("date_range", "")).strip(),
                    "accent": str(d.get("accent", "#17b890")).strip() or "#17b890",
                    "url": str(d.get("url", "")).strip(),
                }
            self._commit()

    def get_all(self, query: str = "", status: str = "") -> list[dict]:
        items = self._ensure()
        q = (query or "").strip().lower()
        st = (status or "").strip().lower()
        out = [dict(v) for v in items.values()]
        out.sort(key=lambda x: int(x.get("num", 9999)))
        if st in TOURNAMENT_STATUSES:
            out = [x for x in out if str(x.get("status", "")).lower() == st]
        if q:
            out = [
                x for x in out
                if q in x.get("name", "").lower()
                or q in x.get("organizer", "").lower()
                or q in x.get("region", "").lower()
                or q in x.get("location", "").lower()
            ]
        return out

    def get(self, tid: str) -> dict | None:
        v = self._ensure().get(tid)
        return dict(v) if v else None

    def create(
        self,
        name: str,
        organizer: str,
        status: str,
        date_range: str,
        accent: str = "#17b890",
        region: str = "Global",
        prize_pool: str = "",
        location: str = "",
        description: str = "",
    ) -> tuple[bool, str, dict | None]:
        name = (name or "").strip()[:120]
        if not name:
            return False, "Nama turnamen wajib diisi.", None
        status = status.lower() if status.lower() in TOURNAMENT_STATUSES else "upcoming"
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent or ""):
            accent = "#17b890"
        with self._locked():
            items = self._ensure()
            next_num = max((int(x.get("num", 0)) for x in items.values()), default=0) + 1
            base_id = _slugify(name)
            tid = base_id if base_id not in items else f"{base_id}-{uuid.uuid4().hex[:4]}"
            rec = {
                "id": tid,
                "num": next_num,
                "name": name,
                "organizer": (organizer or "Riot Games").strip()[:80],
                "status": status,
                "date_range": (date_range or "").strip()[:60],
                "accent": accent,
                "region": (region or "Global").strip()[:40],
                "prize_pool": (prize_pool or "").strip()[:40],
                "location": (location or "").strip()[:80],
                "description": (description or "").strip()[:500],
                "url": "",
            }
            items[tid] = rec
            ok, msg = self._commit("Turnamen berhasil ditambahkan.")
            return ok, msg, (dict(rec) if ok else None)

    def update(
        self,
        tid: str,
        name: str,
        organizer: str,
        status: str,
        date_range: str,
        accent: str = "#17b890",
        region: str = "Global",
        prize_pool: str = "",
        location: str = "",
        description: str = "",
    ) -> tuple[bool, str]:
        name = (name or "").strip()[:120]
        if not name:
            return False, "Nama turnamen wajib diisi."
        status = status.lower() if status.lower() in TOURNAMENT_STATUSES else "upcoming"
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent or ""):
            accent = "#17b890"
        with self._locked():
            items = self._ensure()
            if tid not in items:
                return False, "Turnamen tidak ditemukan."
            items[tid].update({
                "name": name,
                "organizer": (organizer or "Riot Games").strip()[:80],
                "status": status,
                "date_range": (date_range or "").strip()[:60],
                "accent": accent,
                "region": (region or "Global").strip()[:40],
                "prize_pool": (prize_pool or "").strip()[:40],
                "location": (location or "").strip()[:80],
                "description": (description or "").strip()[:500],
            })
            return self._commit("Turnamen berhasil diperbarui.")

    def set_status(self, tid: str, status: str) -> tuple[bool, str]:
        status = (status or "").strip().lower()
        if status not in TOURNAMENT_STATUSES:
            return False, "Status turnamen harus LIVE, Upcoming, Active, atau Done."
        with self._locked():
            items = self._ensure()
            if tid not in items:
                return False, "Turnamen tidak ditemukan."
            items[tid]["status"] = status
            return self._commit(f"Status turnamen diubah menjadi {status.upper()}.")

    def delete(self, tid: str) -> tuple[bool, str]:
        with self._locked():
            items = self._ensure()
            if tid not in items:
                return False, "Turnamen tidak ditemukan."
            del items[tid]
            return self._commit("Turnamen berhasil dihapus.")


class MatchStore(_JsonStore):
    def _ensure(self) -> dict:
        if "items" not in self.data or not isinstance(self.data["items"], dict):
            self.data["items"] = {}
        return self.data["items"]

    @staticmethod
    def _normalize_stream_links(links: dict | None) -> dict:
        src = links if isinstance(links, dict) else {}
        return {
            "youtube": _safe_url(src.get("youtube", "")),
            "twitch": _safe_url(src.get("twitch", "")),
            "tiktok": _safe_url(src.get("tiktok", "")),
            "vod": _safe_url(src.get("vod", "")),
        }

    def seed_if_empty(self, defaults: list[dict]) -> None:
        with self._locked():
            items = self._ensure()
            if items:
                return
            for i, d in enumerate(defaults, start=1):
                mid = str(d.get("id") or f"m-{i}")
                items[mid] = {
                    "id": mid,
                    "order": i,
                    "tournament_id": str(d.get("tournament_id", "masters-santiago")),
                    "tournament_name": str(d.get("tournament_name", "")),
                    "tournament_stage": str(d.get("tournament_stage", "")),
                    "team_a_code": str(d.get("team_a_code", "")),
                    "team_a": str(d.get("team_a", "")),
                    "team_a_tag": str(d.get("team_a_tag", "")),
                    "flag_a": str(d.get("flag_a", "🏳️")),
                    "team_b_code": str(d.get("team_b_code", "")),
                    "team_b": str(d.get("team_b", "")),
                    "team_b_tag": str(d.get("team_b_tag", "")),
                    "flag_b": str(d.get("flag_b", "🏳️")),
                    "format": str(d.get("format", "BO3")).upper(),
                    "time": str(d.get("time", "12:00")),
                    "scheduled_at": str(d.get("scheduled_at", d.get("time", "12:00"))),
                    "status": str(d.get("status", "upcoming")).lower(),
                    "score_a": d.get("score_a", "-"),
                    "score_b": d.get("score_b", "-"),
                    "accent": str(d.get("accent", "#17b890")),
                    "elapsed": str(d.get("elapsed", "")),
                    "has_stats": bool(d.get("has_stats", False)),
                    "stats_status": str(d.get("stats_status", "Pending")),
                    "vods_status": str(d.get("vods_status", "Pending")),
                    "stream_links": self._normalize_stream_links(d.get("stream_links")),
                    "maps": list(d.get("maps", [])),
                    "lineup_team_name": str(d.get("lineup_team_name", "")),
                    "lineup_players": list(d.get("lineup_players", [])),
                }
            self._commit()

    def get_all(self, tournament_id: str | None = None, status: str | None = None) -> list[dict]:
        items = self._ensure()
        out = [dict(v) for v in items.values()]
        out.sort(key=lambda x: int(x.get("order", 9999)))
        if tournament_id:
            out = [x for x in out if x.get("tournament_id") == tournament_id]
        if status and status.lower() in ("upcoming", "live", "done"):
            st = status.lower()
            out = [x for x in out if x.get("status") == st]
        return out

    def get(self, mid: str) -> dict | None:
        v = self._ensure().get(mid)
        return dict(v) if v else None

    def create(self, payload: dict) -> tuple[bool, str, dict | None]:
        ta_code = (payload.get("team_a_code") or "").strip().upper()
        tb_code = (payload.get("team_b_code") or "").strip().upper()
        if not ta_code or not tb_code:
            return False, "Tim A dan Tim B wajib dipilih.", None
        if ta_code == tb_code:
            return False, "Tim A dan Tim B tidak boleh sama.", None
        fmt = (payload.get("format") or "BO3").strip().upper()
        if fmt not in ("BO1", "BO3", "BO5"):
            fmt = "BO3"
        status = (payload.get("status") or "upcoming").strip().lower()
        if status not in ("upcoming", "live", "done"):
            status = "upcoming"
        sched = (payload.get("scheduled_at") or "").strip()[:60]
        short_time = (payload.get("time") or "").strip()[:16]
        if not short_time and sched:
            m = re.search(r"(\d{1,2}:\d{2})", sched)
            short_time = m.group(1) if m else sched[:10]
        stream_links = self._normalize_stream_links(payload.get("stream_links"))
        vods_status = "Available" if (stream_links["vod"] or stream_links["youtube"] or stream_links["twitch"]) else "Pending"
        with self._locked():
            items = self._ensure()
            min_order = min((int(x.get("order", 0)) for x in items.values()), default=1)
            mid = f"m-{uuid.uuid4().hex[:8]}"
            rec = {
                "id": mid,
                "order": min_order - 1,
                "tournament_id": str(payload.get("tournament_id", "")),
                "tournament_name": str(payload.get("tournament_name", "")),
                "tournament_stage": (payload.get("tournament_stage") or "Group Stage").strip()[:80],
                "team_a_code": ta_code,
                "team_a": (payload.get("team_a") or ta_code).strip()[:60],
                "team_a_tag": (payload.get("team_a_tag") or f"#{ta_code}").strip()[:16],
                "flag_a": (payload.get("flag_a") or "🎮").strip()[:8],
                "team_b_code": tb_code,
                "team_b": (payload.get("team_b") or tb_code).strip()[:60],
                "team_b_tag": (payload.get("team_b_tag") or f"#{tb_code}").strip()[:16],
                "flag_b": (payload.get("flag_b") or "🎮").strip()[:8],
                "format": fmt,
                "time": short_time or "TBD",
                "scheduled_at": sched or short_time or "TBD",
                "status": status,
                "score_a": 0,
                "score_b": 0,
                "accent": (payload.get("accent") or "#17b890").strip(),
                "elapsed": "",
                "has_stats": False,
                "stats_status": "Pending",
                "vods_status": vods_status,
                "stream_links": stream_links,
                "maps": [],
                "lineup_team_name": f"{(payload.get('team_a') or ta_code).upper()} LINEUP",
                "lineup_players": [],
            }
            items[mid] = rec
            ok, msg = self._commit("Jadwal pertandingan berhasil disimpan.")
            return ok, msg, (dict(rec) if ok else None)

    def update(self, mid: str, payload: dict) -> tuple[bool, str]:
        ta_code = (payload.get("team_a_code") or "").strip().upper()
        tb_code = (payload.get("team_b_code") or "").strip().upper()
        if not ta_code or not tb_code:
            return False, "Tim A dan Tim B wajib dipilih."
        if ta_code == tb_code:
            return False, "Tim A dan Tim B tidak boleh sama."
        fmt = (payload.get("format") or "BO3").strip().upper()
        if fmt not in ("BO1", "BO3", "BO5"):
            fmt = "BO3"
        status = (payload.get("status") or "upcoming").strip().lower()
        if status not in ("upcoming", "live", "done"):
            status = "upcoming"
        sched = (payload.get("scheduled_at") or "").strip()[:60]
        short_time = (payload.get("time") or "").strip()[:16]
        if not short_time and sched:
            m = re.search(r"(\d{1,2}:\d{2})", sched)
            short_time = m.group(1) if m else sched[:10]
        stream_links = self._normalize_stream_links(payload.get("stream_links"))
        vods_status = "Available" if (stream_links["vod"] or stream_links["youtube"] or stream_links["twitch"]) else "Pending"
        with self._locked():
            items = self._ensure()
            if mid not in items:
                return False, "Pertandingan tidak ditemukan."
            items[mid].update({
                "tournament_stage": (payload.get("tournament_stage") or items[mid].get("tournament_stage", "")).strip()[:80],
                "team_a_code": ta_code,
                "team_a": (payload.get("team_a") or ta_code).strip()[:60],
                "team_b_code": tb_code,
                "team_b": (payload.get("team_b") or tb_code).strip()[:60],
                "format": fmt,
                "time": short_time or items[mid].get("time", "TBD"),
                "scheduled_at": sched or items[mid].get("scheduled_at", "TBD"),
                "status": status,
                "stream_links": stream_links,
                "vods_status": vods_status,
            })
            return self._commit("Jadwal pertandingan berhasil diperbarui.")

    def save_map_result(
        self,
        mid: str,
        map_index: int,
        map_name: str,
        score_a: int,
        score_b: int,
        mvp: str,
        players_a: list[dict],
        players_b: list[dict],
        mark_done: bool = False,
    ) -> tuple[bool, str]:
        if score_a < 0 or score_b < 0:
            return False, "Skor tidak boleh negatif."
        if not (1 <= map_index <= 5):
            return False, "Nomor map tidak valid."
        with self._locked():
            items = self._ensure()
            m = items.get(mid)
            if not m:
                return False, "Pertandingan tidak ditemukan."
            maps = list(m.get("maps", []))
            entry = {
                "index": map_index,
                "map_name": (map_name or "").strip()[:40],
                "score_a": int(score_a),
                "score_b": int(score_b),
                "mvp": (mvp or "").strip()[:40],
                "players_a": players_a,
                "players_b": players_b,
            }
            replaced = False
            for idx, existing in enumerate(maps):
                if int(existing.get("index", 0)) == map_index:
                    maps[idx] = entry
                    replaced = True
                    break
            if not replaced:
                maps.append(entry)
            maps.sort(key=lambda x: int(x.get("index", 0)))
            m["maps"] = maps

            wins_a = sum(1 for x in maps if int(x.get("score_a", 0)) > int(x.get("score_b", 0)))
            wins_b = sum(1 for x in maps if int(x.get("score_b", 0)) > int(x.get("score_a", 0)))
            m["score_a"] = wins_a
            m["score_b"] = wins_b
            m["has_stats"] = True
            m["stats_status"] = "Available"

            # Update lineup from team A players if present
            names_a = [p.get("name", "").strip() for p in players_a if p.get("name", "").strip()]
            if names_a:
                m["lineup_players"] = names_a[:5]

            fmt = m.get("format", "BO3")
            win_target = 1 if fmt == "BO1" else (3 if fmt == "BO5" else 2)
            if mark_done or wins_a >= win_target or wins_b >= win_target:
                m["status"] = "done"
                if not m.get("elapsed"):
                    m["elapsed"] = "Baru saja"
            else:
                if m.get("status") == "upcoming":
                    m["status"] = "live"
            return self._commit(f"Hasil Map {map_index} berhasil disimpan. Skor series: {wins_a} - {wins_b}.")

    def delete(self, mid: str) -> tuple[bool, str]:
        with self._locked():
            items = self._ensure()
            if mid not in items:
                return False, "Pertandingan tidak ditemukan."
            del items[mid]
            return self._commit("Pertandingan berhasil dihapus.")

    def delete_by_tournament(self, tid: str) -> None:
        with self._locked():
            items = self._ensure()
            for k in [k for k, v in items.items() if v.get("tournament_id") == tid]:
                del items[k]
            self._commit()


class NewsStore(_JsonStore):
    def _ensure(self) -> dict:
        if "items" not in self.data or not isinstance(self.data["items"], dict):
            self.data["items"] = {}
        return self.data["items"]

    def seed_if_empty(self, defaults: list[dict]) -> None:
        with self._locked():
            items = self._ensure()
            if items:
                return
            for i, d in enumerate(defaults, start=1):
                slug = str(d.get("slug") or _slugify(d.get("title", f"news-{i}")))
                nid = str(d.get("id") or f"n-{i}")
                items[nid] = {
                    "id": nid,
                    "num": i,
                    "slug": slug,
                    "title": str(d.get("title", "")).strip(),
                    "author": str(d.get("author", "META Esports Desk")).strip(),
                    "date": str(d.get("date", datetime.now().strftime("%d %b %Y"))).strip(),
                    "badge": str(d.get("badge", "News")).strip(),
                    "summary": str(d.get("summary", "")).strip(),
                    "content": list(d.get("content", [])),
                    "featured": bool(d.get("featured", False)),
                    "thumbnail": str(d.get("thumbnail", "")).strip(),
                    "inline_image": str(d.get("inline_image", "")).strip(),
                }
            self._commit()

    def get_all(self) -> list[dict]:
        items = self._ensure()
        out = [dict(v) for v in items.values()]
        out.sort(key=lambda x: int(x.get("num", 0)), reverse=True)
        return out

    def get(self, nid: str) -> dict | None:
        v = self._ensure().get(nid)
        return dict(v) if v else None

    def get_by_slug(self, slug: str) -> dict | None:
        for v in self._ensure().values():
            if v.get("slug") == slug:
                return dict(v)
        return None

    @staticmethod
    def _parse_paragraphs(raw: str) -> list[str]:
        parts = [p.strip() for p in re.split(r"\r?\n\s*\r?\n|\r?\n", raw or "") if p.strip()]
        return parts

    def create(
        self,
        title: str,
        body_text: str,
        author: str,
        badge: str = "News",
        summary: str = "",
        featured: bool = False,
        thumbnail: str = "",
        inline_image: str = "",
        stream_url: str = "",
    ) -> tuple[bool, str, dict | None]:
        title = (title or "").strip()[:160]
        paragraphs = self._parse_paragraphs(body_text)
        if not title:
            return False, "Judul berita wajib diisi.", None
        if not paragraphs:
            return False, "Isi berita wajib diisi.", None
        if featured and not (thumbnail or "").strip():
            return False, "Thumbnail wajib dipilih jika berita ditandai Featured.", None
        with self._locked():
            items = self._ensure()
            next_num = max((int(x.get("num", 0)) for x in items.values()), default=0) + 1
            base_slug = _slugify(title)
            existing_slugs = {x.get("slug") for x in items.values()}
            slug = base_slug if base_slug not in existing_slugs else f"{base_slug}-{uuid.uuid4().hex[:4]}"
            nid = f"n-{uuid.uuid4().hex[:8]}"
            # Jika featured, matikan featured berita lain agar banner utama jelas
            if featured:
                for x in items.values():
                    x["featured"] = False
            rec = {
                "id": nid,
                "num": next_num,
                "slug": slug,
                "title": title,
                "author": (author or "Admin").strip()[:60],
                "date": datetime.now().strftime("%d %b %Y"),
                "badge": (badge or "News").strip()[:40],
                "summary": (summary or paragraphs[0][:180]).strip()[:260],
                "content": paragraphs,
                "featured": bool(featured),
                "thumbnail": (thumbnail or "").strip()[:300],
                "inline_image": (inline_image or "").strip()[:300],
                "stream_url": _safe_url(stream_url),
            }
            items[nid] = rec
            ok, msg = self._commit("Berita berhasil dipublikasikan.")
            return ok, msg, (dict(rec) if ok else None)

    def update(
        self,
        nid: str,
        title: str,
        body_text: str,
        badge: str = "News",
        summary: str = "",
        featured: bool = False,
        thumbnail: str = "",
        inline_image: str = "",
        stream_url: str = "",
    ) -> tuple[bool, str]:
        title = (title or "").strip()[:160]
        paragraphs = self._parse_paragraphs(body_text)
        if not title:
            return False, "Judul berita wajib diisi."
        if not paragraphs:
            return False, "Isi berita wajib diisi."
        if featured and not (thumbnail or "").strip():
            return False, "Thumbnail wajib dipilih jika berita ditandai Featured."
        with self._locked():
            items = self._ensure()
            if nid not in items:
                return False, "Berita tidak ditemukan."
            if featured:
                for k, x in items.items():
                    if k != nid:
                        x["featured"] = False
            items[nid].update({
                "title": title,
                "badge": (badge or "News").strip()[:40],
                "summary": (summary or paragraphs[0][:180]).strip()[:260],
                "content": paragraphs,
                "featured": bool(featured),
                "thumbnail": (thumbnail or "").strip()[:300],
                "inline_image": (inline_image or "").strip()[:300],
                "stream_url": _safe_url(stream_url),
            })
            return self._commit("Berita berhasil diperbarui.")

    def delete(self, nid: str) -> tuple[bool, str]:
        with self._locked():
            items = self._ensure()
            if nid not in items:
                return False, "Berita tidak ditemukan."
            del items[nid]
            return self._commit("Berita berhasil dihapus.")
