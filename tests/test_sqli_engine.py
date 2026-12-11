"""sqli 引擎的二分逻辑测试：把 ask 换成纯计算，完全不联网。"""
import re
import unittest

from ruasecbox.modules.sqli.engine import BlindInjector

PASSWORD = "s3cr3t"


class _FakeInjector(BlindInjector):
    """继承真实引擎，但把 ask 换成算数，不发任何请求。"""

    def __init__(self, password=PASSWORD):
        self.password = password
        super().__init__(
            url="http://127.0.0.1:1/no-network",
            cookie_template="x={payload}",
        )

    def ask(self, condition):
        # condition 是引擎拼出来的：
        #   (SELECT LENGTH(password) FROM users WHERE ...) > 40
        #   (SELECT ASCII(SUBSTRING(password,1,1)) FROM ...) > 97
        n = int(condition.rsplit(">", 1)[1])

        if "LENGTH" in condition.upper():
            return len(self.password) > n

        m = re.search(r"SUBSTRING\(password,(\d+),1\)", condition)
        pos = int(m.group(1))
        if pos > len(self.password):
            return False
        return ord(self.password[pos - 1]) > n


class TestBisect(unittest.TestCase):
    def test_length(self):
        inj = _FakeInjector()
        self.assertEqual(inj.get_length(), len(PASSWORD))

    def test_chars(self):
        inj = _FakeInjector()
        got = "".join(inj.get_char(i) for i in range(1, len(PASSWORD) + 1))
        self.assertEqual(got, PASSWORD)

    def test_run(self):
        inj = _FakeInjector()
        result = inj.run()
        self.assertEqual(result["password"], PASSWORD)


if __name__ == "__main__":
    unittest.main()