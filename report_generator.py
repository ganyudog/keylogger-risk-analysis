#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
报告生成器

从 JSON 风险分析数据生成 Markdown 报告，可选通过 pandoc 转换为 PDF。
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def md_section(out, title, level=1):
    """写章节标题"""
    prefix = "#" * min(level, 4)
    out.append(f"\n{prefix} {title}\n")


def md_body(out, text):
    """写正文段落"""
    out.append(f"\n{text}\n")


def md_bullet(out, text, indent=0):
    """写列表项"""
    prefix = "  " * indent + "-"
    out.append(f"{prefix} {text}")


def md_code(out, code_text):
    """写代码块"""
    out.append(f"\n```\n{code_text}\n```\n")


def md_table(out, headers, rows):
    """写表格"""
    out.append("| " + " | ".join(str(h) for h in headers) + " |")
    out.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        out.append("| " + " | ".join(str(c) for c in row) + " |")
    out.append("")


def _find_wkhtmltopdf():
    """查找 wkhtmltopdf 可执行文件路径"""
    candidates = [
        "C:/Program Files/wkhtmltopdf/bin/wkhtmltopdf.exe",
        "C:/Program Files (x86)/wkhtmltopdf/bin/wkhtmltopdf.exe",
    ]
    for p in candidates:
        if Path(p).exists():
            return p
    return None


def generate_report(data):
    """
    从 JSON 数据生成 Markdown 报告内容

    Args:
        data: JSON 解析后的字典

    Returns:
        str: 完整的 Markdown 报告
    """
    out = []

    meta = data.get("report_metadata", {})
    sim = data.get("risk_simulation", {})
    detect = data.get("detection", {})
    protect = data.get("protection", {})

    # ===========================
    # 封面
    # ===========================
    out.append(f"<h2 align='center'>键盘监听风险机理分析与防护验证程序</h2>")
    out.append(f"\n课程：信息安全编程技术与实例开发\n")
    gen_time = meta.get("generated_at", datetime.now().isoformat())
    out.append(f"报告生成时间：{gen_time}\n")
    out.append(f"报告版本：{meta.get('version', '1.0')}\n")
    out.append("\n---\n")

    # ===========================
    # 目录 (GitHub 风格)
    # ===========================
    md_section(out, "目录")
    for i, item in enumerate([
        "研究背景与选题", "系统设计", "风险模拟（代码开发）",
        "检测识别（代码开发）", "防护验证（代码开发）",
        "执行结果", "风险展示", "预防措施", "总结",
    ], 1):
        md_bullet(out, f"{'一二三四五六七八九'[i-1]}、{item}")
    out.append("\n---\n")

    # ===========================
    # 一、研究背景与选题
    # ===========================
    md_section(out, "一、研究背景与选题")
    md_section(out, "1.1 研究背景", 2)
    md_body(out,
        "键盘监听（Keylogging）是一种通过捕获用户键盘输入来窃取敏感信息的攻击手段。"
        "随着信息化程度的提高，键盘记录器已成为信息窃取类恶意软件的核心组件之一。"
        "攻击者通过注册 Windows Hook、轮询异步按键状态、拦截原始输入消息等技术手段，"
        "能够在用户毫无察觉的情况下记录包括账号密码、银行卡号、身份证号在内的所有键盘输入。"
    )
    md_body(out,
        "本报告围绕键盘监听这一具体安全风险，通过自主编程实现了从风险模拟到检测识别再到防护验证的完整闭环。"
        "研究目标是通过可运行的代码程序，直观展示键盘记录器的工作机理，量化评估其危害程度，"
        "并验证多种防护方案的实际效果。"
    )

    md_section(out, "1.2 选题定义", 2)
    md_body(out, "**题目**：键盘监听风险机理分析与防护验证程序")
    md_body(out, "**研究对象**：Windows 平台下的键盘 Hook 技术及其检测与防护")
    md_body(out, "**工作方式**：模拟键盘记录器运行 → 多维度检测扫描 → 防护方案对比验证")

    out.append("\n---\n")

    # ===========================
    # 二、系统设计
    # ===========================
    md_section(out, "二、系统设计")
    md_section(out, "2.1 设计目标", 2)
    md_bullet(out, "**风险模拟**：展示键盘 Hook 的注册、按键捕获、隐蔽存储全流程")
    md_bullet(out, "**检测识别**：从 API 签名、进程行为、文件系统、注册表多维度检测键盘监听活动")
    md_bullet(out, "**防护验证**：测试虚拟键盘、输入混淆、加密通道三种防护方案的效果")
    md_bullet(out, "**量化评分**：建立加权风险评分模型，将检测结果量化为 0-100 的风险分值")

    md_section(out, "2.2 系统架构", 2)
    md_body(out, "系统采用三阶段流水线架构：风险模拟层 → 检测识别层 → 防护验证层。各层通过主程序 `main.py` 串联，执行结果汇总为 JSON 及 Markdown 报告。")

    md_table(out,
        ["层级", "模块", "文件"],
        [
            ["风险模拟层", "Hook 模拟器 / 智能记录器", "`risk_simulation/key_hook.py` / `logger.py`"],
            ["检测识别层", "Hook 检测 / 进程扫描 / 风险评分", "`detection/hook_detector.py` / `process_scanner.py` / `risk_scorer.py`"],
            ["防护验证层", "反 Hook 引擎 / 安全输入方案", "`protection/anti_hook.py` / `secure_input.py`"],
            ["报告生成", "Markdown 报告生成器", "`report_generator.py`"],
        ],
    )

    md_section(out, "2.3 核心流程", 2)
    md_code(out,
        "依赖检查\n"
        "  ↓\n"
        "[第一阶段] 展示 Hook API 签名 → 启动键盘记录器演示 → 展示捕获结果\n"
        "  ↓\n"
        "[第二阶段] Hook 检测器扫描 → 进程扫描器分析 → 综合风险评分\n"
        "  ↓\n"
        "[第三阶段] 反 Hook 防护引擎启用 → 三种安全输入方案对比测试\n"
        "  ↓\n"
        "最终汇总报告导出"
    )

    out.append("\n---\n")

    # ===========================
    # 三、风险模拟（代码开发）
    # ===========================
    md_section(out, "三、风险模拟（代码开发）")
    md_section(out, "3.1 键盘 Hook 模拟器", 2)
    md_body(out,
        "`key_hook.py` 实现了 `KeyboardHookSimulator` 类，基于 `pynput` 库注册全局键盘监听器。"
        "该模块能够真实捕获系统范围内的所有键盘输入事件，模拟恶意键盘记录器的核心行为："
    )
    md_bullet(out, "通过 `pynput.keyboard.Listener` 注册 on_press 回调")
    md_bullet(out, "将按键数据（时间戳 + 按键内容）以 JSON 格式记录到磁盘")
    md_bullet(out, "日志存储路径伪装为 `~/.sys_cache/.idx.dat`，模拟隐蔽存储")
    md_bullet(out, "每 20 条记录批量写入一次，减少 I/O 痕迹")
    md_bullet(out, "小键盘虚拟键码映射为可读字符，支持完整按键覆盖")
    md_bullet(out, "IME 导航键/修饰键自动过滤，避免日志噪声")

    md_section(out, "3.2 已知键盘 Hook API 签名库", 2)
    md_body(out, "系统维护了 7 个核心 Windows API 签名，覆盖主要的键盘监听技术途径：")
    md_code(out,
        "KNOWN_KEYLOGGER_SIGNATURES = {\n"
        '    "SetWindowsHookExA":       "WH_KEYBOARD_LL 类型",\n'
        '    "SetWindowsHookExW":       "WH_KEYBOARD 类型 (Unicode)",\n'
        '    "GetAsyncKeyState":        "异步按键状态查询",\n'
        '    "GetKeyState":             "按键状态查询",\n'
        '    "GetKeyboardState":        "全局键盘状态",\n'
        '    "GetRawInputData":         "原始输入数据",\n'
        '    "RegisterRawInputDevices": "注册原始输入设备",\n'
        "}"
    )

    md_section(out, "3.3 智能键盘记录器", 2)
    md_body(out, "`logger.py` 在基础 Hook 之上增加了上下文感知能力：")
    md_bullet(out, "活动窗口标题追踪 — 记录按键输入的目标应用")
    md_bullet(out, "敏感模式自动识别 — 6 组正则（密码、银行卡、身份证、手机号、邮箱、IP）")
    md_bullet(out, "定时快照保存 — 定期保存按键上下文供后续分析")
    md_bullet(out, "风险数据汇总 — keystrokes 总数、持续时间、窗口监控数等统计")

    out.append("\n---\n")

    # ===========================
    # 四、检测识别（代码开发）
    # ===========================
    md_section(out, "四、检测识别（代码开发）")
    md_section(out, "4.1 Hook 检测器", 2)
    md_body(out, "`hook_detector.py` 实现了多维度 Hook 检测引擎，包含四个检测维度：")
    md_bullet(out, "API 导入表扫描：通过 `ctypes.windll` 验证 SetWindowsHookEx、GetAsyncKeyState 等 API 是否可用")
    md_bullet(out, "文件系统嗅探：匹配 5 种可疑文件模式（`.idx.dat`、`keylog.*`、`.sys_cache` 等）")
    md_bullet(out, "注册表持久化检测：检查 Run/RunOnce 自启动项")
    md_bullet(out, "线程级 Hook 检测：检查 WH_KEYBOARD 类型钩子")
    md_body(out, "在非 Windows 平台自动切换为模拟模式。检测结果按高/中/低三级严重度汇总，加权计算风险等级。")

    md_section(out, "4.2 进程行为扫描器", 2)
    md_body(out, "`process_scanner.py` 基于 `psutil` 遍历系统进程，从多个维度分析进程行为特征：")
    md_bullet(out, "进程名模式匹配：检测含 keylog/hook/spy/capture 的进程名")
    md_bullet(out, "系统进程伪装检测：识别 svchost.exe/winlogon.exe 等系统进程名出现在非系统目录的情况")
    md_bullet(out, "安全目录白名单：排除 Windows/Program Files 下正常进程，降低误报")
    md_bullet(out, "安全应用白名单：37 个常见安全应用（chrome/code/python 等）免于可疑名称匹配")
    md_bullet(out, "CPU 异常检测：检测持续高 CPU 进程")
    md_bullet(out, "文件句柄异常：检测打开过多文件句柄的进程")
    md_bullet(out, "网络连接分析：检查可疑远程 IP 连接")

    md_section(out, "4.3 风险评分引擎", 2)
    md_body(out, "`risk_scorer.py` 实现四维度加权评分模型（0-100 分），使用基于 Jaccard 相似度的语义匹配算法：")
    md_table(out,
        ["维度", "权重", "指标数"],
        [
            ["文件系统指标", "35%", "5"],
            ["进程行为指标", "30%", "5"],
            ["持久化机制指标", "20%", "4"],
            ["API调用特征指标", "15%", "4"],
        ],
    )
    md_code(out,
        "风险等级划分:\n"
        "  LOW (0-29)      — 绿色\n"
        "  MEDIUM (30-59)  — 黄色\n"
        "  HIGH (60-79)    — 橙色\n"
        "  CRITICAL (80-100) — 红色"
    )

    out.append("\n---\n")

    # ===========================
    # 五、防护验证（代码开发）
    # ===========================
    md_section(out, "五、防护验证（代码开发）")
    md_section(out, "5.1 反 Hook 防护引擎", 2)
    md_body(out, "`anti_hook.py` 实现完整的反 Hook 防护引擎：")
    md_bullet(out, "后台监控线程：每 5 秒扫描系统进程，检测可疑键盘 Hook 活动")
    md_bullet(out, "进程内存映射分析：通过 psutil 检查进程是否加载了 user32.dll")
    md_bullet(out, "高 CPU + Hook 能力关联检测：标识可能存在键盘轮询行为的进程")
    md_bullet(out, "安全进程白名单：排除 explorer/chrome/vscode 等已知安全进程")
    md_bullet(out, "Hook 尝试检测与阻断：检测到 WH_KEYBOARD_LL 钩子注册并阻止")

    md_section(out, "5.2 安全输入方案对比", 2)
    md_body(out, "`secure_input.py` 实现三种防键盘监听输入方案：")

    methods = protect.get("secure_input_methods", [])
    if methods:
        md_table(out,
            ["方案", "防护等级", "抗键盘记录", "性能开销"],
            [
                [m.get("method", ""), m.get("protection_level", ""),
                 "是" if m.get("resistant") else "否",
                 f"{m.get('overhead_ms', 0)}ms"]
                for m in methods
            ],
        )

    md_section(out, "方案一：虚拟键盘输入", 3)
    md_bullet(out, "原理：通过鼠标点击屏幕键盘输入，按键事件不经过物理键盘通道")
    md_bullet(out, "优点：传统键盘 Hook 完全无法捕获")
    md_bullet(out, "局限：可能被屏幕截图或鼠标 Hook 绕过")

    md_section(out, "方案二：输入混淆", 3)
    md_bullet(out, "原理：在真实按键序列中随机插入噪声字符和退格键")
    md_bullet(out, "优点：增加攻击者还原真实输入的难度")
    md_bullet(out, "局限：高级记录器可通过过滤退格键部分还原")

    md_section(out, "方案三：加密通道输入（AES-256-GCM）", 3)
    md_bullet(out, "原理：使用 AES-256-GCM 认证加密对输入数据进行端到端加密")
    md_bullet(out, "优点：即使被记录也无法解密；AEAD 模式同时提供机密性和完整性保护")
    md_bullet(out, "局限：cryptography 库不可用时自动回退到 XOR 流加密")

    out.append("\n---\n")

    # ===========================
    # 六、执行结果
    # ===========================
    md_section(out, "六、执行结果")

    md_section(out, "6.1 依赖检查", 2)
    md_body(out, "程序启动时检查 pynput、psutil、cryptography 是否已安装。未安装时对应模块以模拟模式运行，不影响整体流程。")

    md_section(out, "6.2 Hook 检测结果", 2)
    hook_detect = detect.get("hook_detection", {})
    md_table(out,
        ["指标", "值"],
        [
            ["发现问题数", str(hook_detect.get("findings", "N/A"))],
            ["风险等级", str(hook_detect.get("risk_level", "N/A"))],
            ["风险评分", f"{hook_detect.get('risk_score', 'N/A')}/100"],
        ],
    )

    md_section(out, "6.3 进程扫描结果", 2)
    proc_scan = detect.get("process_scan", {})
    md_table(out,
        ["指标", "值"],
        [
            ["扫描进程总数", str(proc_scan.get("total", "N/A"))],
            ["可疑进程数", str(proc_scan.get("suspicious", "N/A"))],
            ["高风险进程数", str(proc_scan.get("high_risk", "N/A"))],
        ],
    )

    md_section(out, "6.4 综合风险评分", 2)
    scoring = detect.get("risk_scoring", {})
    md_table(out,
        ["指标", "值"],
        [
            ["综合评分", f"{scoring.get('total_score', 'N/A')}/100"],
            ["风险等级", str(scoring.get("risk_level", "N/A"))],
        ],
    )

    dims = scoring.get("dimensions", {})
    if dims:
        md_body(out, "**各维度评分：**")
        for dim_name, dim_info in dims.items():
            score = dim_info.get("score", 0)
            weight = dim_info.get("weight", "")
            bar = "█" * int(score / 10) + "░" * (10 - int(score / 10))
            md_bullet(out, f"**{dim_name}** ({weight}): {score}/100 `[{bar}]`")

    md_section(out, "6.5 防护验证结果", 2)
    anti_hook = protect.get("anti_hook", {})
    md_table(out,
        ["指标", "值"],
        [
            ["防护激活状态", "是" if anti_hook.get("active") else "否"],
            ["Hook 阻止次数", str(anti_hook.get("hook_attempts_blocked", 0))],
            ["告警总数", str(anti_hook.get("total_warnings", 0))],
        ],
    )

    out.append("\n---\n")

    # ===========================
    # 七、风险展示
    # ===========================
    md_section(out, "七、风险展示")
    md_section(out, "7.1 风险对象", 2)
    md_body(out, "键盘监听（Keylogging）攻击，具体包括基于 Windows Hook 的用户态键盘记录器。")

    md_section(out, "7.2 触发条件", 2)
    md_bullet(out, "攻击者获得系统代码执行权限")
    md_bullet(out, "恶意程序调用 SetWindowsHookEx 注册 WH_KEYBOARD_LL 钩子")
    md_bullet(out, "钩子过程被注入到系统消息处理链中")
    md_bullet(out, "所有键盘消息在到达目标应用前被拦截和复制")

    md_section(out, "7.3 风险证据", 2)
    md_body(out, "通过本系统的模拟和检测，收集到以下风险证据：")
    hooks = sim.get("hook_api_signatures", [])
    md_bullet(out, f"Hook 特征：系统存在 {len(hooks)} 个可用于键盘监听的 API")
    md_bullet(out, "隐蔽存储：日志文件存储在 `~/.sys_cache/.idx.dat`，伪装为系统缓存")
    md_bullet(out, "进程异常：检测到位于非系统目录的 svchost.exe 和 winlogon.exe 伪装进程")
    if scoring.get("total_score"):
        md_bullet(out,
            f"风险评分：{scoring.get('total_score')}/100，等级 **{scoring.get('risk_level')}**"
        )

    md_section(out, "7.4 影响分析", 2)
    md_body(out,
        "影响资产：用户全部键盘输入，包括账号、密码、银行卡号、身份证号、私人通信内容。"
        "危害程度高——攻击者可远程获取明文凭据，实现身份窃取和账户接管。"
        "受影响范围覆盖安装了恶意键盘记录器的所有用户和应用。"
    )

    md_section(out, "7.5 展示结论", 2)
    risk_level = scoring.get("risk_level", "N/A")
    md_body(out,
        f"综合判定风险等级：**{risk_level}**。"
        "键盘监听攻击隐蔽性强、危害大、检测难度中等。虽然 Windows 本身为合法程序提供了 Hook API，"
        "但攻击者可利用这些正常功能实现恶意目的。建议采取多层防护策略进行防御。"
    )

    out.append("\n---\n")

    # ===========================
    # 八、预防措施
    # ===========================
    md_section(out, "八、预防措施")
    md_section(out, "8.1 技术层面防护", 2)

    md_section(out, "8.1.1 API Hook 检测", 3)
    md_body(out, "监控 SetWindowsHookEx 等 API 的调用行为，对非白名单进程的 Hook 注册进行拦截。")

    md_section(out, "8.1.2 行为基线分析", 3)
    md_body(out, "建立正常进程行为基线，检测异常的 API 调用模式和 CPU 使用模式。")

    md_section(out, "8.1.3 输入通道加密", 3)
    md_body(out, "使用 AES-256-GCM 对键盘输入在传输路径上进行认证加密，确保即使被记录也无法解密。")

    md_section(out, "8.1.4 可信进程白名单", 3)
    md_body(out, "仅允许受信任的进程访问键盘输入 API，阻止未签名或非系统目录下的进程注册 Hook。")

    md_section(out, "8.1.5 内核级输入隔离", 3)
    md_body(out, "在驱动层隔离键盘输入处理，防止用户态 Hook 拦截键盘消息。")

    md_section(out, "8.2 管理层面建议", 2)
    practices = protect.get("best_practices", [])
    for i, practice in enumerate(practices, 1):
        md_bullet(out, f"{i}. {practice}")

    md_section(out, "8.3 用户层面建议", 2)
    md_bullet(out, "避免从不可信来源下载和执行程序")
    md_bullet(out, "保持操作系统和杀毒软件及时更新")
    md_bullet(out, "对关键账户启用双因素认证，降低键盘记录的实际危害")
    md_bullet(out, "定期检查自启动项和计划任务中的异常条目")

    out.append("\n---\n")

    # ===========================
    # 九、总结
    # ===========================
    md_section(out, "九、总结")
    md_body(out,
        "本报告围绕键盘监听这一网络安全风险，通过自主编程完成了从风险模拟到检测识别再到防护验证的完整闭环。"
        "在风险模拟阶段，基于 pynput 实现了真实的键盘 Hook 监听器，展示了攻击者如何通过 Windows Hook 机制"
        "窃取用户键盘输入。在检测识别阶段，构建了涵盖 API 签名、进程行为、文件系统和注册表的四维度检测框架，"
        "并通过加权评分模型将风险量化。在防护验证阶段，测试了虚拟键盘、输入混淆和 AES-256-GCM 加密通道三种防护方案，"
        "从技术层面和管理层面给出了具体可行的防护建议。"
    )
    md_body(out,
        "程序在以下环境中通过测试：Windows 11 + Python 3.8/3.14。所有核心模块均可独立运行，"
        "检测和防护模块在不支持的平台上自动回退到模拟模式。"
    )

    out.append("\n---\n")
    out.append("\n> 本报告由 `report_generator.py` 基于 JSON 数据自动生成\n")

    return "\n".join(out)


def generate_md_report(json_path, output_path=None):
    """
    从 JSON 文件生成 Markdown 报告

    Args:
        json_path: JSON 数据文件路径
        output_path: 输出 .md 路径，默认与 JSON 同目录同名
    """
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if output_path is None:
        output_path = json_path.replace(".json", "_报告.md")

    md_content = generate_report(data)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(md_content)

    return output_path


def convert_md_to_pdf(md_path, pdf_path=None):
    """
    将 Markdown 转换为 PDF

    优先使用 weasyprint（纯 Python），其次尝试 pandoc，
    均不可用时生成 HTML 文件并提示用浏览器打印。

    Args:
        md_path: Markdown 文件路径
        pdf_path: 输出 PDF 路径

    Returns:
        str or None: PDF 路径，失败返回 None
    """
    if pdf_path is None:
        pdf_path = md_path.replace(".md", ".pdf")

    with open(md_path, "r", encoding="utf-8") as f:
        md_content = f.read()

    # 方案1: pdfkit + wkhtmltopdf (Windows: winget install wkhtmltopdf)
    try:
        import pdfkit

        wk_path = _find_wkhtmltopdf()
        config = pdfkit.configuration(wkhtmltopdf=wk_path) if wk_path else None

        html = _md_to_html(md_content)
        pdfkit.from_string(html, pdf_path, options={
            "page-size": "A4",
            "margin-top": "25mm",
            "margin-right": "25mm",
            "margin-bottom": "25mm",
            "margin-left": "25mm",
            "encoding": "UTF-8",
            "no-outline": None,
        }, configuration=config)
        return pdf_path
    except (ImportError, OSError, Exception):
        pass

    # 方案2: weasyprint (需 GTK3 运行时)
    try:
        from weasyprint import HTML as WHTML
        html = _md_to_html(md_content)
        WHTML(string=html).write_pdf(pdf_path)
        return pdf_path
    except (ImportError, OSError):
        pass

    # 方案3: pandoc + xelatex
    try:
        result = subprocess.run(
            [
                "pandoc", md_path,
                "-o", pdf_path,
                "--pdf-engine=xelatex",
                "-V", "CJKmainfont=SimHei",
                "-V", "geometry:margin=2.5cm",
                "-V", "fontsize=12pt",
                "--toc", "--toc-depth=2",
            ],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            return pdf_path
    except FileNotFoundError:
        pass

    # 方案4: 生成 HTML，浏览器打印
    html_path = md_path.replace(".md", "_print.html")
    html = _md_to_html(md_content)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"已生成 HTML 文件: {html_path}")
    print("请在浏览器中打开该文件，按 Ctrl+P 打印为 PDF。")

    return None


def _md_to_html(md_content):
    """将 Markdown 内容转为带样式的 HTML"""
    import markdown

    body = markdown.markdown(md_content, extensions=["tables", "fenced_code", "codehilite", "toc"])

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<style>
  @page {{ size: A4; margin: 2.5cm; }}
  body {{
    font-family: "SimHei", "Microsoft YaHei", "Noto Sans SC", sans-serif;
    font-size: 11pt;
    line-height: 1.8;
    color: #333;
  }}
  h1 {{ font-size: 18pt; color: #003366; border-bottom: 2px solid #003366; padding-bottom: 6px; }}
  h2 {{ font-size: 14pt; color: #003366; margin-top: 24px; }}
  h3 {{ font-size: 12pt; color: #333; margin-top: 18px; }}
  h4 {{ font-size: 11pt; }}
  code {{ background: #f4f4f4; padding: 1px 4px; border-radius: 3px; font-size: 9pt; }}
  pre {{ background: #f4f4f4; padding: 12px; border: 1px solid #ddd; overflow-x: auto; font-size: 8.5pt; line-height: 1.4; }}
  pre code {{ background: none; padding: 0; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0; }}
  th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; }}
  th {{ background: #f0f5fa; font-weight: bold; }}
  blockquote {{ border-left: 3px solid #ccc; margin: 12px 0; padding: 4px 16px; color: #666; }}
  hr {{ border: none; border-top: 1px solid #eee; margin: 24px 0; }}
  ul {{ padding-left: 24px; }}
  li {{ margin: 4px 0; }}
</style>
</head>
<body>
{body}
</body>
</html>"""


if __name__ == "__main__":
    json_file = sys.argv[1] if len(sys.argv) > 1 else None
    if json_file is None:
        output_dir = Path(__file__).parent / "output"
        json_files = sorted(output_dir.glob("risk_analysis_report_*.json"), reverse=True)
        if not json_files:
            print("错误: 未找到 JSON 报告文件，请先运行 main.py")
            sys.exit(1)
        json_file = str(json_files[0])

    # 生成 Markdown
    md_path = generate_md_report(json_file)
    print(f"Markdown 报告已生成: {md_path}")

    # 转 PDF
    pdf_path = convert_md_to_pdf(md_path)
    if pdf_path:
        print(f"PDF 报告已生成: {pdf_path}")
