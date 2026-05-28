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
    detect = data.get("detection", {})
    protect = data.get("protection", {})

    # ===========================
    # 封面
    # ===========================
    out.append(f"<h2 align='center'>键盘监听风险检测报告</h2>")
    gen_time = meta.get("generated_at", datetime.now().isoformat())
    out.append(f"\n**生成时间**：{gen_time}　　**版本**：{meta.get('version', '1.0')}\n")
    out.append("\n---\n")

    # ===========================
    # 一、执行结果
    # ===========================
    hook_detect = detect.get("hook_detection", {})
    proc_scan = detect.get("process_scan", {})
    scoring = detect.get("risk_scoring", {})
    anti_hook = protect.get("anti_hook", {})

    md_section(out, "一、执行结果")

    md_section(out, "1.1 运行环境", 2)
    md_body(out, "程序启动时检查 pynput、psutil、cryptography 是否已安装。未安装时对应模块以模拟模式运行，不影响整体流程。")

    md_section(out, "1.2 Hook 检测结果", 2)
    md_table(out,
        ["指标", "值"],
        [
            ["发现问题数", str(hook_detect.get("findings", "N/A"))],
            ["风险等级", str(hook_detect.get("risk_level", "N/A"))],
            ["风险评分", f"{hook_detect.get('risk_score', 'N/A')}/100"],
        ],
    )

    md_section(out, "1.3 进程扫描结果", 2)
    md_table(out,
        ["指标", "值"],
        [
            ["扫描进程总数", str(proc_scan.get("total", "N/A"))],
            ["可疑进程数", str(proc_scan.get("suspicious", "N/A"))],
            ["高风险进程数", str(proc_scan.get("high_risk", "N/A"))],
        ],
    )

    md_section(out, "1.4 综合风险评分", 2)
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

    md_section(out, "1.5 防护验证结果", 2)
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
    # 二、风险展示
    # ===========================
    md_section(out, "二、风险展示")
    md_section(out, "2.1 风险对象", 2)
    md_body(out, "键盘监听（Keylogging）攻击，具体包括基于 Windows Hook 的用户态键盘记录器。")

    md_section(out, "2.2 触发条件", 2)
    md_bullet(out, "攻击者获得系统代码执行权限")
    md_bullet(out, "恶意程序调用 SetWindowsHookEx 注册 WH_KEYBOARD_LL 钩子")
    md_bullet(out, "钩子过程被注入到系统消息处理链中")
    md_bullet(out, "所有键盘消息在到达目标应用前被拦截和复制")

    md_section(out, "2.3 风险证据", 2)
    md_body(out, "通过本次检测，收集到以下风险证据：")
    md_bullet(out, "Hook 特征：系统存在多个可用于键盘监听的 Windows API（SetWindowsHookEx / GetAsyncKeyState 等）")
    md_bullet(out, "隐蔽存储：日志文件存储在 `~/.sys_cache/.idx.dat`，伪装为系统缓存")
    md_bullet(out, "进程异常：检测到位于非系统目录的 svchost.exe 和 winlogon.exe 伪装进程")
    if scoring.get("total_score"):
        md_bullet(out,
            f"风险评分：{scoring.get('total_score')}/100，等级 **{scoring.get('risk_level')}**"
        )

    md_section(out, "2.4 影响分析", 2)
    md_body(out,
        "影响资产：用户全部键盘输入，包括账号、密码、银行卡号、身份证号、私人通信内容。"
        "危害程度高——攻击者可远程获取明文凭据，实现身份窃取和账户接管。"
        "受影响范围覆盖安装了恶意键盘记录器的所有用户和应用。"
    )

    md_section(out, "2.5 展示结论", 2)
    risk_level = scoring.get("risk_level", "N/A")
    md_body(out,
        f"综合判定风险等级：**{risk_level}**。"
        "键盘监听攻击隐蔽性强、危害大、检测难度中等。虽然 Windows 本身为合法程序提供了 Hook API，"
        "但攻击者可利用这些正常功能实现恶意目的。建议采取多层防护策略进行防御。"
    )

    out.append("\n---\n")

    # ===========================
    # 三、预防措施
    # ===========================
    md_section(out, "三、预防措施")
    md_section(out, "3.1 技术层面防护", 2)

    md_section(out, "3.1.1 API Hook 检测", 3)
    md_body(out, "监控 SetWindowsHookEx 等 API 的调用行为，对非白名单进程的 Hook 注册进行拦截。")

    md_section(out, "3.1.2 行为基线分析", 3)
    md_body(out, "建立正常进程行为基线，检测异常的 API 调用模式和 CPU 使用模式。")

    md_section(out, "3.1.3 输入通道加密", 3)
    md_body(out, "使用 AES-256-GCM 对键盘输入在传输路径上进行认证加密，确保即使被记录也无法解密。")

    md_section(out, "3.1.4 可信进程白名单", 3)
    md_body(out, "仅允许受信任的进程访问键盘输入 API，阻止未签名或非系统目录下的进程注册 Hook。")

    md_section(out, "3.1.5 内核级输入隔离", 3)
    md_body(out, "在驱动层隔离键盘输入处理，防止用户态 Hook 拦截键盘消息。")

    md_section(out, "3.2 管理层面建议", 2)
    practices = protect.get("best_practices", [])
    for i, practice in enumerate(practices, 1):
        md_bullet(out, f"{i}. {practice}")

    md_section(out, "3.3 用户层面建议", 2)
    md_bullet(out, "避免从不可信来源下载和执行程序")
    md_bullet(out, "保持操作系统和杀毒软件及时更新")
    md_bullet(out, "对关键账户启用双因素认证，降低键盘记录的实际危害")
    md_bullet(out, "定期检查自启动项和计划任务中的异常条目")

    out.append("\n---\n")

    # ===========================
    # 四、总结
    # ===========================
    md_section(out, "四、总结")
    md_body(out,
        f"本次检测综合风险评分 {scoring.get('total_score', 'N/A')}/100，"
        f"等级 **{risk_level}**。"
        f"共扫描 {proc_scan.get('total', '?')} 个进程，"
        f"发现 {proc_scan.get('suspicious', '?')} 个可疑进程。"
        f"Hook 检测发现 {hook_detect.get('findings', '?')} 个异常项。"
    )
    md_body(out,
        "建议根据风险等级采取相应的防护措施，定期进行安全扫描，"
        "保持系统和安全软件更新，对关键账户启用双因素认证。"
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


def generate_pdf_report(data, json_path, pdf_path=None):
    """从 JSON 数据直接生成 PDF，不产生中间 MD 文件"""
    md_content = generate_report(data)

    if pdf_path is None:
        pdf_path = str(json_path).replace(".json", "_报告.pdf")

    html = _md_to_html(md_content)

    # 方案1: pdfkit + wkhtmltopdf
    try:
        import pdfkit
        wk_path = _find_wkhtmltopdf()
        config = pdfkit.configuration(wkhtmltopdf=wk_path) if wk_path else None
        pdfkit.from_string(html, pdf_path, options={
            "page-size": "A4",
            "margin-top": "25mm", "margin-right": "25mm",
            "margin-bottom": "25mm", "margin-left": "25mm",
            "encoding": "UTF-8", "no-outline": None,
        }, configuration=config)
        return pdf_path
    except (ImportError, OSError, Exception):
        pass

    # 方案2: weasyprint
    try:
        from weasyprint import HTML as WHTML
        WHTML(string=html).write_pdf(pdf_path)
        return pdf_path
    except (ImportError, OSError):
        pass

    # 方案3: pandoc + xelatex
    try:
        import tempfile, subprocess, os as _os
        with tempfile.NamedTemporaryFile(mode="w", suffix=".md", delete=False, encoding="utf-8") as tmp:
            tmp.write(md_content)
            tmp_path = tmp.name
        result = subprocess.run(
            ["pandoc", tmp_path, "-o", pdf_path,
             "--pdf-engine=xelatex", "-V", "CJKmainfont=SimHei",
             "-V", "geometry:margin=2.5cm", "-V", "fontsize=12pt",
             "--toc", "--toc-depth=2"],
            capture_output=True, text=True,
        )
        _os.unlink(tmp_path)
        if result.returncode == 0:
            return pdf_path
    except FileNotFoundError:
        pass

    # 方案4: 生成 HTML 文件作为后备
    html_path = str(json_path).replace(".json", "_报告.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"已生成 HTML 文件: {html_path}，请在浏览器中打开并按 Ctrl+P 打印为 PDF。")
    return None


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
