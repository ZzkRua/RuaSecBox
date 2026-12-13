# -*- coding: utf-8 -*-
"""Cookie 模板契约测试：占位符替换与缺失校验，不发真实请求。"""
import unittest

from ruasecbox.modules.sqli.engine import BlindInjector


class _FakeResponse:
    status_code = 200
    text = "Welcome back"


class TestCookieTemplate(unittest.TestCase):
    def test_missing_placeholder_raises(self):
        with self.assertRaises(ValueError):
            BlindInjector(url="http://x", cookie_template="TrackingId=abc")

    def test_placeholder_replaced(self):
        inj = BlindInjector(
            url="http://x",
            cookie_template="TrackingId=abc{payload}; session=xyz",
            payload_template="' AND ({condition})--;",
        )
        captured = {}

        def fake_get(url, headers=None, timeout=None):
            captured["cookie"] = headers.get("Cookie", "")
            return _FakeResponse()

        inj.session.get = fake_get
        result = inj.ask("1=1")

        self.assertTrue(result)
        self.assertEqual(
            captured["cookie"],
            "TrackingId=abc' AND (1=1)--;; session=xyz",
        )

    def test_numeric_quote(self):
        """闭合符写在 payload 模板里，这里验证不带引号的情况。"""
        inj = BlindInjector(
            url="http://x",
            cookie_template="id={payload}",
            payload_template=" AND ({condition})--;",
        )
        captured = {}

        def fake_get(url, headers=None, timeout=None):
            captured["cookie"] = headers.get("Cookie", "")
            return _FakeResponse()

        inj.session.get = fake_get
        inj.ask("1=1")

        self.assertEqual(captured["cookie"], "id= AND (1=1)--;")

    def test_sleep_placeholder_replaced(self):
        """时间模式下 {sleep} 要替换成配置的秒数。"""
        inj = BlindInjector(
            url="http://x",
            cookie_template="c={payload}",
            payload_template="'||(SELECT CASE WHEN ({condition}) THEN pg_sleep({sleep}) ELSE pg_sleep(0) END)--",
            sleep_seconds=2.5,
        )
        cookie = inj._build_cookie("1=1")
        self.assertIn("pg_sleep(2.5)", cookie)
        self.assertIn("CASE WHEN (1=1)", cookie)

    def test_invalid_mode_raises(self):
        with self.assertRaises(ValueError):
            BlindInjector(
                url="http://x",
                cookie_template="c={payload}",
                mode="whatever",
            )


if __name__ == "__main__":
    unittest.main()
