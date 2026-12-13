"""Exercise local session boundaries using synthetic records only."""

import unittest
from unittest.mock import Mock, patch

from flask import session

from ruasecbox.modules.sqli import web
from ruasecbox.web import create_app


class WebPrivacyTests(unittest.TestCase):
    def setUp(self):
        # Never read or modify a live store. No external requests or tasks.
        for key in ("_JOBS", "_INJECTORS"):
            store = patch.object(web, key, {})
            store.start()
            self.addCleanup(store.stop)
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only"})
        self.a = self.app.test_client()
        self.b = self.app.test_client()
        for client in (self.a, self.b):
            client.get("/tools/sqli/")

    def record(self, client, status="done"):
        with client.session_transaction() as browser:
            owner = browser["private_owner"]
        with self.app.test_request_context():
            session["private_owner"] = owner
            job_id = web._new_job()
        web._update(job_id, status=status, password="private-sample", hits=["name-sample"])
        return job_id

    def post(self, client, path):
        with client.session_transaction() as browser:
            token = browser["csrf_token"]
        return client.post("/tools/sqli/api/" + path, headers={"X-CSRF-Token": token})

    def test_history_only_contains_own_summary(self):
        own = self.record(self.a)
        self.record(self.b)
        items = self.a.get("/tools/sqli/api/history").get_json()["items"]
        self.assertEqual([item["id"] for item in items], [own])
        self.assertEqual(set(items[0]), {"id", "status", "requests", "started_at"})
        self.assertEqual(self.app.test_client().get("/tools/sqli/api/history").get_json()["items"], [])

    def test_other_browser_cannot_read_or_stop(self):
        job_id = self.record(self.a, "running")
        worker = web._INJECTORS[job_id] = Mock()
        path = "/tools/sqli/api/progress/" + job_id
        self.assertEqual(self.b.get(path).status_code, 404)
        self.assertEqual(self.post(self.b, "stop/" + job_id).status_code, 404)
        worker.stop.assert_not_called()
        response = self.a.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_owner", response.get_json())

    def test_clear_requires_csrf_and_respects_session(self):
        done = self.record(self.a)
        active = self.record(self.a, "running")
        other = self.record(self.b)
        worker = web._INJECTORS[active] = Mock()
        self.assertEqual(self.a.post("/tools/sqli/api/clear").status_code, 403)
        self.assertEqual(self.post(self.a, "clear").get_json()["cleared"], 2)
        worker.stop.assert_called_once()
        self.assertNotIn(active, web._INJECTORS)
        web._finish(active, status="done")
        for job_id in (active, done):
            self.assertEqual(self.a.get("/tools/sqli/api/progress/" + job_id).status_code, 404)
        self.assertEqual(self.post(self.a, "clear").get_json()["cleared"], 0)
        self.assertEqual(self.b.get("/tools/sqli/api/progress/" + other).status_code, 200)

    def test_pages_and_private_responses_are_not_cached(self):
        for url in ("/", "/tools/leak/", "/tools/sqli/", "/tools/sqli/api/history",
                    "/tools/sqli/api/progress/unknown"):
            with self.subTest(url=url):
                response = self.a.get(url)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
        html = self.a.get("/tools/sqli/").get_data(as_text=True)
        self.assertIn('id="private-view" class="shielded"', html)
        self.assertIn('id="privacy-shield" checked', html)
        self.assertIn("privacy.js", html)
