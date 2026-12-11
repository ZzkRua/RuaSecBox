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
            quote="'",
            comment="--;",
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
        """闭合符留空（数字型注入）时不应残留引号。"""
        inj = BlindInjector(
            url="http://x",
            cookie_template="id={payload}",
            quote="",
            comment="--;",
        )
        captured = {}

        def fake_get(url, headers=None, timeout=None):
            captured["cookie"] = headers.get("Cookie", "")
            return _FakeResponse()

        inj.session.get = fake_get
        inj.ask("1=1")

        self.assertEqual(captured["cookie"], "id= AND (1=1)--;")


if __name__ == "__main__":
    unittest.main()
