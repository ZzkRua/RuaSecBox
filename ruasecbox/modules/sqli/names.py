# -*- coding: utf-8 -*-
"""名单判定：给一个用户名列表，逐个问「他是不是管理员」。

核心逻辑来自作者的桌面脚本 admin_finder.py：
- ``for`` 循环遍历名单
- 把名字填进判定条件的 ``{name}`` 占位符
- 调 ``injector.ask(condition)`` 判真假

中文名需要 URL 编码，否则塞不进 HTTP header。
"""

from urllib.parse import quote


def check_names(injector, names_text, condition_template, on_progress=None):
    """逐个判定名单里的名字，返回命中的列表。

    ``injector`` 传一个已经配置好的 BlindInjector（用它的 ask 判真假）。
    ``condition_template`` 里用 ``{name}`` 表示名字的位置。
    """
    hits = []
    names = names_text.strip().splitlines()

    for name in names:
        name = name.strip()
        if not name:
            continue

        # 把名字填进条件模板（中文要 URL 编码）
        condition = condition_template.replace("{name}", quote(name))

        # 问一次：他是不是管理员
        hit = injector.ask(condition)
        if hit:
            hits.append(name)

        if on_progress:
            on_progress(name, hit)

    return hits
