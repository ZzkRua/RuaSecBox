# -*- coding: utf-8 -*-
"""UNION 拖库的解析与提示规则测试：不联网。"""
import unittest

from ruasecbox.modules.sqli.union import add_hints, parse_rows


class TestParseRows(unittest.TestCase):
    def test_skip_header(self):
        html = (
            "<table>"
            "<tr><th>名称</th><th>价格</th></tr>"
            "<tr><td>Gift</td><td>$10</td></tr>"
            "</table>"
        )
        self.assertEqual(parse_rows(html), [("Gift", "$10")])

    def test_no_table(self):
        self.assertEqual(parse_rows("<html><body>nothing</body></html>"), [])


class TestHints(unittest.TestCase):
    def test_admin_username(self):
        rows = add_hints([("administrator", "s3cr3tP@ssw0rd")])
        self.assertIn("用户名可疑", rows[0]["hints"])

    def test_normal_username_no_admin_hint(self):
        rows = add_hints([("zhangsan", "p@ssword123")])
        self.assertNotIn("用户名可疑", rows[0]["hints"])

    def test_short_password_not_plaintext(self):
        rows = add_hints([("bob", "x")])
        self.assertNotIn("疑似明文", rows[0]["hints"])

    def test_hash_not_plaintext(self):
        rows = add_hints([("bob", "5f4dcc3b5aa765d61d8327deb882cf99")])
        self.assertNotIn("疑似明文", rows[0]["hints"])

    def test_empty(self):
        self.assertEqual(add_hints([]), [])


if __name__ == "__main__":
    unittest.main()
