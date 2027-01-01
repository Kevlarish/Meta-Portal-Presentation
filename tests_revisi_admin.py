"""Unit & Integration Test Suite untuk fitur Revisi META.PORTAL:
- Role Admin & Guard 403 (UserStore + admin_required)
- TournamentStore CRUD & Fitur Status (LIVE, Active, Upcoming, Done)
- MatchStore CRUD, Stream Links & Input Result 5v5 (save_map_result)
- NewsStore CRUD, Drag & Drop Upload & YouTube Thumbnail
- ForumStore Admin CRUD (update_thread, delete_thread, delete_comment)
- Redirect /watch & Livestream YouTube Embed + Agregasi /stats 30+ Pemain
"""
from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.TemporaryDirectory()
os.environ["DATA_DIR"] = _TMP.name
os.environ["PROD"] = "0"

import web_models as m
import app as w


class TestAdminAndStoresUnit(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.p = Path(self.td.name)

    def test_61_userstore_admin_role(self):
        us = m.UserStore(self.p / "u.json")
        us.register("member01", "m1@example.org", "Pass123!")
        self.assertFalse(us.is_admin("member01"))
        ok, _ = us.create_or_promote_admin("adm01", "adm@example.org", "Admin123!")
        self.assertTrue(ok)
        self.assertTrue(us.is_admin("adm01"))
        self.assertEqual(us.get_role("adm01"), "admin")

    def test_62_userstore_set_role(self):
        us = m.UserStore(self.p / "u.json")
        us.register("userA", "ua@example.org", "Pass123!")
        ok, _ = us.set_role("userA", "admin")
        self.assertTrue(ok)
        self.assertTrue(us.is_admin("userA"))
        ok_bad, _ = us.set_role("userA", "superroot")
        self.assertFalse(ok_bad)

    def test_63_tournament_crud_and_status_feature(self):
        ts = m.TournamentStore(self.p / "t.json")
        ok, _, rec = ts.create("VCT Masters Bangkok", "Riot Games", "upcoming", "1-15 Mar", "#17b890", "Global", "$500,000", "Bangkok", "Turnamen utama")
        self.assertTrue(ok)
        tid = rec["id"]
        # Uji fitur Status: live, active, upcoming, done
        for st in ("live", "active", "upcoming", "done"):
            ok_st, _ = ts.set_status(tid, st)
            self.assertTrue(ok_st)
            self.assertEqual(ts.get(tid)["status"], st)
        ok_inv, _ = ts.set_status(tid, "invalid_status")
        self.assertFalse(ok_inv)

    def test_64_tournament_filter_by_status_and_query(self):
        ts = m.TournamentStore(self.p / "t.json")
        ts.create("Masters Santiago", "Riot Games", "live", "19 Nov", "#8a2be2", "Americas")
        ts.create("VCL Korea", "Riot Games", "active", "19 Dec", "#17b890", "Korea")
        self.assertEqual(len(ts.get_all(status="active")), 1)
        self.assertEqual(len(ts.get_all(query="korea")), 1)

    def test_65_matchstore_create_validation_and_stream_links(self):
        ms = m.MatchStore(self.p / "m.json")
        ok_same, _, _ = ms.create({"team_a_code": "PRX", "team_b_code": "PRX"})
        self.assertFalse(ok_same)
        ok, _, rec = ms.create({
            "tournament_id": "t-1",
            "tournament_name": "Masters Santiago",
            "team_a_code": "PRX",
            "team_a": "Paper Rex",
            "team_b_code": "T1",
            "team_b": "T1",
            "format": "BO3",
            "scheduled_at": "12 Mar 2026, 13:00",
            "status": "live",
            "stream_links": {"youtube": "https://www.youtube.com/watch?v=l9VxSMFMlKI"},
        })
        self.assertTrue(ok)
        self.assertEqual(rec["vods_status"], "Available")

    def test_66_matchstore_save_map_result_5v5_and_auto_series_score(self):
        ms = m.MatchStore(self.p / "m.json")
        _, _, rec = ms.create({"team_a_code": "PRX", "team_b_code": "T1", "format": "BO3"})
        mid = rec["id"]
        p_a = [{"name": "f0rsakeN", "agent": "Jett", "acs": "285", "kills": "24", "deaths": "14", "assists": "6", "hs": "31%", "fk": "5", "fd": "2"}]
        p_b = [{"name": "Meteor", "agent": "Cypher", "acs": "210", "kills": "17", "deaths": "19", "assists": "4", "hs": "27%", "fk": "2", "fd": "3"}]
        ms.save_map_result(mid, 1, "Lotus", 13, 8, "f0rsakeN", p_a, p_b)
        self.assertEqual(ms.get(mid)["score_a"], 1)
        self.assertEqual(ms.get(mid)["status"], "live")
        ms.save_map_result(mid, 2, "Sunset", 13, 10, "Jinggg", p_a, p_b)
        updated = ms.get(mid)
        self.assertEqual((updated["score_a"], updated["score_b"]), (2, 0))
        self.assertEqual(updated["status"], "done")

    def test_67_newsstore_crud_and_featured_rule(self):
        ns = m.NewsStore(self.p / "n.json")
        # Featured tanpa thumbnail harus ditolak
        ok_bad, _, _ = ns.create("Berita Utama", "Isi paragraf.", "adm01", featured=True, thumbnail="")
        self.assertFalse(ok_bad)
        ok, _, rec = ns.create(
            "PRX Juara", "Paragraf 1.\n\nParagraf 2.", "adm01",
            badge="Tournament", featured=True,
            thumbnail="https://img.youtube.com/vi/l9VxSMFMlKI/hqdefault.jpg",
            stream_url="https://www.youtube.com/watch?v=l9VxSMFMlKI",
        )
        self.assertTrue(ok)
        self.assertEqual(len(rec["content"]), 2)
        self.assertTrue(ns.get_by_slug(rec["slug"])["featured"])

    def test_68_forumstore_admin_crud(self):
        fs = m.ForumStore(self.p / "f.json")
        th = fs.create_thread("Judul Awal", "Isi awal", "DemoUser")
        fs.add_comment(th["id"], "User2", "Komentar kedua")
        ok_up, _ = fs.update_thread(th["id"], "Judul Diedit Admin", "Isi diedit")
        self.assertTrue(ok_up)
        self.assertEqual(fs.get_thread(th["id"])["title"], "Judul Diedit Admin")
        ok_dc, _ = fs.delete_comment(th["id"], 1)
        self.assertTrue(ok_dc)
        self.assertEqual(fs.get_thread(th["id"])["replies_count"], 1)
        ok_dt, _ = fs.delete_thread(th["id"])
        self.assertTrue(ok_dt)
        self.assertIsNone(fs.get_thread(th["id"]))


class TestAdminAndViewerIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        us = w.get_store()
        us.register("member99", "m99@example.org", "Member123!")
        us.create_or_promote_admin("adm99", "adm99@example.org", "Admin123!")

    def _login(self, client, username, password):
        with client.session_transaction() as s:
            s["csrf"] = "init_csrf"
        return client.post("/login", data={"username": username, "password": password, "csrf_token": "init_csrf"})

    def test_69_member_blocked_403_on_admin(self):
        c = w.app.test_client()
        self._login(c, "member99", "Member123!")
        r = c.get("/admin")
        self.assertEqual(r.status_code, 403)

    def test_70_admin_dashboard_and_inline_status_update(self):
        c = w.app.test_client()
        r_login = self._login(c, "adm99", "Admin123!")
        self.assertTrue(r_login.headers["Location"].endswith("/home"))
        r_adm = c.get("/admin")
        self.assertEqual(r_adm.status_code, 200)
        tid = w.get_tournaments().get_all()[0]["id"]
        with c.session_transaction() as s:
            tok = s["csrf"]
        r_st = c.post(f"/admin/tournaments/{tid}/status", data={"csrf_token": tok, "status": "active"})
        self.assertEqual(r_st.status_code, 302)
        self.assertEqual(w.get_tournaments().get(tid)["status"], "active")
        c.post(f"/admin/tournaments/{tid}/status", data={"csrf_token": tok, "status": "live"})

    def test_71_watch_redirect_and_youtube_embed(self):
        c = w.app.test_client()
        self._login(c, "adm99", "Admin123!")
        r_no_id = c.get("/watch")
        self.assertEqual(r_no_id.status_code, 302)
        self.assertIn("id=", r_no_id.headers["Location"])
        r_live = c.get(r_no_id.headers["Location"])
        self.assertEqual(r_live.status_code, 200)
        self.assertIn(b"youtube.com/embed/", r_live.data)

    def test_72_stats_expanded_30_players_and_youtube_thumb_helper(self):
        c = w.app.test_client()
        self._login(c, "adm99", "Admin123!")
        r = c.get("/stats")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"f0rsakeN", r.data)
        self.assertIn(b"ZmjjKK", r.data)
        thumb = w._youtube_thumbnail_url("https://www.youtube.com/watch?v=l9VxSMFMlKI")
        self.assertEqual(thumb, "https://img.youtube.com/vi/l9VxSMFMlKI/hqdefault.jpg")


if __name__ == "__main__":
    unittest.main(verbosity=2)
