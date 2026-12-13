# -*- coding: utf-8 -*-
"""名单判定的单元测试：不联网，用假 injector。"""
import unittest

from ruasecbox.modules.sqli.names import check_names


class FakeInjector:
    """只会对指定名字返回 True 的假引擎。"""

    def __init__(self, admins):
        self.admins = admins
        self.asked = []

    def ask(self, condition):
        self.asked.append(condition)
        return any(name in condition for name in self.admins)


class TestCheckNames(unittest.TestCase):
    def test_hit_only_admin(self):
        inj = FakeInjector({"wangwu"})
        hits = check_names(inj, "zhangsan\nlisi\nwangwu", "(username='{name}')")
        self.assertEqual(hits, ["wangwu"])

    def test_empty_name_skipped(self):
        inj = FakeInjector({"wangwu"})
        hits = check_names(inj, "wangwu\n\n  \n", "(username='{name}')")
        self.assertEqual(hits, ["wangwu"])
        self.assertEqual(len(inj.asked), 1)

    def test_chinese_name_url_encoded(self):
        inj = FakeInjector({"王五"})
        check_names(inj, "王五", "(username='{name}')")
        # 中文应被 URL 编码后再塞进条件
        self.assertIn("%E7%8E%8B%E4%BA%94", inj.asked[0])
        self.assertNotIn("王五", inj.asked[0])

    def test_no_hits(self):
        inj = FakeInjector({"nobody"})
        hits = check_names(inj, "a\nb\nc", "(username='{name}')")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
