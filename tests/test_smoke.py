"""Smoke tests: the app starts and its normal user journeys work.

They deliberately do not test the vulnerabilities, so the tests are not a
walkthrough. Finding those is the exercise.
"""
import http.cookiejar
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from vulnlend.app import Handler, make_server


class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.server = make_server("127.0.0.1", 0, Path(cls.tmp.name))
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def opener(self):
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, op, path):
        return op.open(self.base + path).read().decode()

    def post(self, op, path, data):
        return op.open(self.base + path, urllib.parse.urlencode(data).encode()).read().decode()

    def login(self, username, password):
        op = self.opener()
        self.post(op, "/login", {"username": username, "password": password})
        user_id = {"ada": 2, "tunde": 3}[username]
        code = Handler.state.pending_otp[user_id]
        html = self.post(op, f"/otp?uid={user_id}", {"code": code})
        return op, html

    def test_home_and_help(self):
        op = self.opener()
        self.assertIn("Quick loans", self.get(op, "/"))
        self.assertIn("repay", self.get(op, "/help?q=repay").lower())

    def test_login_journey(self):
        op, dashboard = self.login("ada", "password1")
        self.assertIn("Welcome, Ada Nwankwo", dashboard)
        self.assertIn("#101", dashboard)

    def test_wrong_password(self):
        op = self.opener()
        self.assertIn("wrong password", self.post(op, "/login", {"username": "ada", "password": "nope"}))

    def test_apply_for_loan(self):
        op, _ = self.login("tunde", "tunde2020")
        page = self.post(op, "/apply", {"amount": "50000", "term_months": "3", "purpose": "Stock", "interest_rate": "24"})
        self.assertIn("NGN 50,000", page)

    def test_dashboard_requires_login(self):
        op = self.opener()
        self.assertIn("Log in", self.get(op, "/dashboard"))

    def test_unknown_page(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener().open(self.base + "/nothing-here")
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
