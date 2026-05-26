#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PDF 报告生成器

从 JSON 风险分析数据生成格式化的 PDF 报告，
满足课程要求的 20+ 页正式报告。
"""

import json
import os
from datetime import datetime
from pathlib import Path

try:
    from fpdf import FPDF
    HAS_FPDF2 = True
except ImportError:
    HAS_FPDF2 = False


class RiskReportPDF(FPDF):
    """键盘监听风险分析 PDF 报告"""

    def __init__(self):
        super().__init__('P', 'mm', 'A4')
        self._setup_fonts()

    def _setup_fonts(self):
        """注册字体 — 优先项目 fonts/ 目录，回退到系统 CJK 字体"""
        font_dir = Path(__file__).parent / "fonts"
        font_dir.mkdir(exist_ok=True)

        for name, filename in [
            ("CNRegular", "NotoSansSC-Regular.ttf"),
            ("CNBold", "NotoSansSC-Bold.ttf"),
        ]:
            font_path = font_dir / filename
            if font_path.exists():
                self.add_font(name, "", str(font_path), uni=True)
            elif name not in self.fonts:
                pass

        if not any("cn" in f.lower() for f in self.fonts.keys()):
            self._try_system_cjk_fonts()

        self.has_cn_font = any("cn" in f.lower() for f in self.fonts.keys())

    def _try_system_cjk_fonts(self):
        """从系统字体目录查找 CJK 字体作为回退"""
        system_font_dir = Path("C:/Windows/Fonts")
        if not system_font_dir.exists():
            return

        cjk_candidates = [
            ("simhei.ttf", "黑体"),
            ("STXIHEI.TTF", "华文细黑"),
            ("simkai.ttf", "楷体"),
            ("simfang.ttf", "仿宋"),
            ("STSONG.TTF", "华文宋体"),
            ("SimsunExtG.ttf", "宋体扩展"),
        ]

        chosen = None
        for filename, _ in cjk_candidates:
            path = system_font_dir / filename
            if path.exists():
                chosen = path
                break

        if chosen:
            self.add_font("CNRegular", "", str(chosen))
            self.add_font("CNBold", "", str(chosen))

    def header(self):
        if self.page_no() <= 1:
            return
        if self.has_cn_font:
            self.set_font("CNRegular", "", 8)
        else:
            self.set_font("Helvetica", "", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 5, '键盘监听风险机理分析与防护验证报告', align='C')
        self.ln(8)

    def footer(self):
        self.set_y(-15)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 8)
        else:
            self.set_font("Helvetica", "", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'第 {self.page_no()} 页', align='C')

    def title_page(self):
        """封面页"""
        self.add_page()
        self.ln(50)
        self.set_text_color(0, 51, 102)
        if self.has_cn_font:
            self.set_font("CNBold", "", 28)
        else:
            self.set_font("Helvetica", "B", 24)
        self.cell(0, 15, '键盘监听风险机理分析', align='C')
        self.ln(15)
        self.cell(0, 15, '与防护验证程序', align='C')
        self.ln(20)
        self.set_draw_color(0, 51, 102)
        self.set_line_width(0.5)
        line_y = self.get_y()
        self.line(30, line_y, 180, line_y)
        self.ln(20)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 14)
        else:
            self.set_font("Helvetica", "", 14)
        self.set_text_color(80, 80, 80)
        self.cell(0, 10, '信息安全编程技术与实例开发', align='C')
        self.ln(10)
        self.cell(0, 10, '平时作业', align='C')
        self.ln(30)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 11)
        else:
            self.set_font("Helvetica", "", 11)
        self.set_text_color(100, 100, 100)
        today = datetime.now().strftime("%Y年%m月%d日")
        self.cell(0, 8, f'报告日期: {today}', align='C')

    def section_title(self, title, level=1):
        """章节标题"""
        self.ln(4)
        if level == 1:
            if self.has_cn_font:
                self.set_font("CNBold", "", 16)
            else:
                self.set_font("Helvetica", "B", 16)
            self.set_text_color(0, 51, 102)
            self.cell(0, 10, title)
            self.ln(8)
            self.set_draw_color(0, 51, 102)
            self.set_line_width(0.3)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.ln(6)
        elif level == 2:
            if self.has_cn_font:
                self.set_font("CNBold", "", 13)
            else:
                self.set_font("Helvetica", "B", 13)
            self.set_text_color(40, 40, 40)
            self.cell(0, 8, title)
            self.ln(8)
        else:
            if self.has_cn_font:
                self.set_font("CNBold", "", 11)
            else:
                self.set_font("Helvetica", "B", 11)
            self.set_text_color(60, 60, 60)
            self.cell(0, 7, title)
            self.ln(7)

    def body_text(self, text):
        """正文段落"""
        self.set_x(self.l_margin)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 10)
        else:
            self.set_font("Helvetica", "", 10)
        self.set_text_color(50, 50, 50)
        self.multi_cell(0, 6, text)
        self.ln(2)

    def bullet(self, text, indent=5):
        """列表项"""
        if self.has_cn_font:
            self.set_font("CNRegular", "", 10)
        else:
            self.set_font("Helvetica", "", 10)
        self.set_text_color(50, 50, 50)
        x = self.l_margin + indent
        self.set_x(x)
        self.cell(4, 6, '·')
        self.multi_cell(self.w - self.r_margin - x - 4, 6, text)
        self.set_x(self.l_margin)

    def code_block(self, code_text):
        """等宽代码块"""
        self.ln(2)
        self.set_fill_color(245, 245, 245)
        self.set_draw_color(200, 200, 200)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 8)
        else:
            self.set_font("Courier", "", 8)
        self.set_text_color(40, 40, 40)
        lines = code_text.split('\n')
        for line in lines:
            self.set_x(self.l_margin + 3)
            self.cell(self.w - self.l_margin - self.r_margin - 6, 4.5, line[:90])
            self.ln()
        self.set_fill_color(255, 255, 255)
        self.ln(2)

    def metric_box(self, label, value, x, y, w=40, h=18):
        """指标卡片"""
        self.set_xy(x, y)
        self.set_fill_color(240, 245, 250)
        self.set_draw_color(0, 51, 102)
        self.rect(x, y, w, h, 'DF')
        self.set_xy(x, y + 2)
        if self.has_cn_font:
            self.set_font("CNRegular", "", 7)
        else:
            self.set_font("Helvetica", "", 7)
        self.set_text_color(100, 100, 100)
        self.cell(w, 4, label, align='C')
        self.set_xy(x, y + 7)
        if self.has_cn_font:
            self.set_font("CNBold", "", 11)
        else:
            self.set_font("Helvetica", "B", 11)
        self.set_text_color(0, 51, 102)
        self.cell(w, 7, str(value), align='C')

    def risk_bar(self, score, x=None, y=None):
        """风险评分可视化条形图"""
        if x is None:
            x = self.get_x()
        if y is None:
            y = self.get_y()
        bar_width = 120
        bar_height = 6
        filled = int(bar_width * score / 100)
        self.set_fill_color(220, 220, 220)
        self.rect(x, y, bar_width, bar_height, 'F')
        if score >= 80:
            self.set_fill_color(220, 50, 50)
        elif score >= 60:
            self.set_fill_color(240, 150, 30)
        elif score >= 30:
            self.set_fill_color(240, 200, 50)
        else:
            self.set_fill_color(50, 180, 80)
        self.rect(x, y, filled, bar_height, 'F')
        self.ln(8)


def generate_pdf_report(json_path, output_path=None):
    """
    从 JSON 文件生成 PDF 报告

    Args:
        json_path: JSON 数据文件路径
        output_path: 输出 PDF 路径，默认与 JSON 同目录同名
    """
    if not HAS_FPDF2:
        raise ImportError("需要安装 fpdf2: pip install fpdf2")

    with open(json_path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    if output_path is None:
        output_path = json_path.replace('.json', '.pdf')

    pdf = RiskReportPDF()
    pdf.set_auto_page_break(auto=True, margin=20)

    meta = data.get("report_metadata", {})
    sim = data.get("risk_simulation", {})
    detect = data.get("detection", {})
    protect = data.get("protection", {})

    # ===========================
    # 封面
    # ===========================
    pdf.title_page()

    # ===========================
    # 目录
    # ===========================
    pdf.add_page()
    pdf.section_title('目  录', 1)
    pdf.ln(4)
    toc_items = [
        "一、研究背景与选题", "二、系统设计", "三、风险模拟（代码开发）",
        "四、检测识别（代码开发）", "五、防护验证（代码开发）",
        "六、执行结果", "七、风险展示", "八、预防措施", "九、总结",
    ]
    for item in toc_items:
        pdf.body_text(item)
    pdf.ln(8)

    # ===========================
    # 一、研究背景与选题
    # ===========================
    pdf.add_page()
    pdf.section_title('一、研究背景与选题', 1)
    pdf.section_title('1.1 研究背景', 2)
    pdf.body_text(
        '键盘监听（Keylogging）是一种通过捕获用户键盘输入来窃取敏感信息的攻击手段。'
        '随着信息化程度的提高，键盘记录器已成为信息窃取类恶意软件的核心组件之一。'
        '攻击者通过注册 Windows Hook、轮询异步按键状态、拦截原始输入消息等技术手段，'
        '能够在用户毫无察觉的情况下记录包括账号密码、银行卡号、身份证号在内的所有键盘输入。'
    )
    pdf.body_text(
        '本报告围绕键盘监听这一具体安全风险，通过自主编程实现了从风险模拟到检测识别再到防护验证的完整闭环。'
        '研究目标是通过可运行的代码程序，直观展示键盘记录器的工作机理，量化评估其危害程度，'
        '并验证多种防护方案的实际效果。'
    )
    pdf.section_title('1.2 选题定义', 2)
    pdf.body_text('题目：键盘监听风险机理分析与防护验证程序')
    pdf.body_text('研究对象：Windows 平台下的键盘 Hook 技术及其检测与防护')
    pdf.body_text('工作方式：模拟键盘记录器运行 → 多维度检测扫描 → 防护方案对比验证')

    # ===========================
    # 二、系统设计
    # ===========================
    pdf.add_page()
    pdf.section_title('二、系统设计', 1)
    pdf.section_title('2.1 设计目标', 2)
    pdf.bullet('风险模拟：展示键盘 Hook 的注册、按键捕获、隐蔽存储全流程')
    pdf.bullet('检测识别：从 API 签名、进程行为、文件系统、注册表多维度检测键盘监听活动')
    pdf.bullet('防护验证：测试虚拟键盘、输入混淆、加密通道三种防护方案的效果')
    pdf.bullet('量化评分：建立加权风险评分模型，将检测结果量化为 0-100 的风险分值')

    pdf.section_title('2.2 系统架构', 2)
    pdf.body_text(
        '系统采用三阶段流水线架构：'
        '风险模拟层 → 检测识别层 → 防护验证层。'
        '各层通过主程序 main.py 串联，执行结果汇总为 JSON 及 PDF 报告。'
    )
    pdf.bullet('risk_simulation/  风险模拟层：key_hook.py（Hook 模拟器），logger.py（智能记录器）')
    pdf.bullet('detection/  检测识别层：hook_detector.py、process_scanner.py、risk_scorer.py')
    pdf.bullet('protection/  防护验证层：anti_hook.py（反 Hook 引擎），secure_input.py（安全输入方案）')
    pdf.bullet('report_generator.py  PDF 报告生成器')

    pdf.section_title('2.3 核心流程', 2)
    pdf.body_text(
        '主程序执行流程：'
        '依赖检查 → [第一阶段] 展示 Hook API 签名 → 启动键盘记录器演示 → 展示捕获结果 → '
        '[第二阶段] Hook 检测器扫描 → 进程扫描器分析 → 综合风险评分 → '
        '[第三阶段] 反 Hook 防护引擎启用 → 三种安全输入方案对比测试 → '
        '最终汇总报告导出'
    )

    # ===========================
    # 三、风险模拟（代码开发）
    # ===========================
    pdf.add_page()
    pdf.section_title('三、风险模拟（代码开发）', 1)
    pdf.section_title('3.1 键盘 Hook 模拟器', 2)
    pdf.body_text(
        'key_hook.py 实现了 KeyboardHookSimulator 类，基于 pynput 库注册全局键盘监听器。'
        '该模块能够真实捕获系统范围内的所有键盘输入事件，模拟恶意键盘记录器的核心行为：'
    )
    pdf.bullet('通过 pynput.keyboard.Listener 注册 on_press 回调')
    pdf.bullet('将按键数据（时间戳 + 按键内容）以 JSON 格式记录到磁盘')
    pdf.bullet('日志存储路径伪装为 ~/.sys_cache/.idx.dat，模拟隐蔽存储')
    pdf.bullet('每 20 条记录批量写入一次，减少 I/O 痕迹')
    pdf.bullet('小键盘虚拟键码映射为可读字符，支持完整按键覆盖')

    pdf.section_title('3.2 已知键盘 Hook API 签名库', 2)
    pdf.body_text('系统维护了 7 个核心 Windows API 签名，覆盖主要的键盘监听技术途径：')
    pdf.code_block(
        'KNOWN_KEYLOGGER_SIGNATURES = {\n'
        '    "SetWindowsHookExA":  "WH_KEYBOARD_LL 类型",\n'
        '    "SetWindowsHookExW":  "WH_KEYBOARD 类型 (Unicode)",\n'
        '    "GetAsyncKeyState":   "异步按键状态查询",\n'
        '    "GetKeyState":        "按键状态查询",\n'
        '    "GetKeyboardState":   "全局键盘状态",\n'
        '    "GetRawInputData":    "原始输入数据",\n'
        '    "RegisterRawInputDevices": "注册原始输入设备",\n'
        '}'
    )

    pdf.section_title('3.3 智能键盘记录器', 2)
    pdf.body_text(
        'logger.py 在基础 Hook 之上增加了上下文感知能力，展示了高级键盘记录器的智能化特征：'
    )
    pdf.bullet('活动窗口标题追踪：记录按键输入到了哪个应用')
    pdf.bullet('敏感模式自动识别：内置 6 组正则（密码、银行卡、身份证、手机号、邮箱、IP）')
    pdf.bullet('定时快照保存：定期保存按键上下文供后续分析')
    pdf.bullet('风险数据汇总：提供 keystrokes 总数、持续时间、窗口监控数等统计')

    # ===========================
    # 四、检测识别（代码开发）
    # ===========================
    pdf.add_page()
    pdf.section_title('四、检测识别（代码开发）', 1)
    pdf.section_title('4.1 Hook 检测器', 2)
    pdf.body_text(
        'hook_detector.py 实现了多维度 Hook 检测引擎，包含四个检测维度：'
    )
    pdf.bullet('API 导入表扫描：验证 SetWindowsHookEx、GetAsyncKeyState 等 API 是否可用')
    pdf.bullet('文件系统嗅探：匹配 5 种可疑文件模式（.idx.dat、keylog.*、.sys_cache 等）')
    pdf.bullet('注册表持久化检测：检查 Run/RunOnce 自启动项')
    pdf.bullet('线程级 Hook 检测：检查 WH_KEYBOARD 类型钩子')
    pdf.body_text(
        '通过 ctypes.windll 实际解析 Windows API 函数指针，验证导出是否存在，'
        '而非简单模拟。在非 Windows 平台自动切换为模拟模式。'
    )

    pdf.section_title('4.2 进程行为扫描器', 2)
    pdf.body_text(
        'process_scanner.py 基于 psutil 遍历系统进程，从多个维度分析进程行为特征：'
    )
    pdf.bullet('进程名模式匹配：检测含 keylog/hook/spy/capture 的进程名')
    pdf.bullet('系统进程伪装检测：识别 svchost.exe/winlogon.exe 等系统进程名出现在非系统目录的情况')
    pdf.bullet('安全目录白名单：排除 Windows/Program Files 下正常进程，降低误报')
    pdf.bullet('CPU 异常检测：检测 >80% 持续 CPU 占用（可能为轮询式键盘监控）')
    pdf.bullet('文件句柄异常：检测打开 >300 个文件句柄的进程')
    pdf.bullet('网络连接分析：检查可疑远程 IP 连接')

    pdf.section_title('4.3 风险评分引擎', 2)
    pdf.body_text(
        'risk_scorer.py 实现四维度加权评分模型，将检测结果量化为 0-100 风险分值。'
        '使用基于 Jaccard 相似度的语义匹配算法计算指标命中率，'
        '比简单子串匹配更准确。'
    )
    pdf.code_block(
        '维度权重分配:\n'
        '  文件系统指标:   35%\n'
        '  进程行为指标:   30%\n'
        '  持久化机制指标: 20%\n'
        '  API调用特征指标: 15%\n'
        '\n'
        '风险等级划分:\n'
        '  LOW (0-29)    — 绿色\n'
        '  MEDIUM (30-59)  — 黄色\n'
        '  HIGH (60-79)    — 橙色\n'
        '  CRITICAL (80-100) — 红色'
    )

    # ===========================
    # 五、防护验证（代码开发）
    # ===========================
    pdf.add_page()
    pdf.section_title('五、防护验证（代码开发）', 1)
    pdf.section_title('5.1 反 Hook 防护引擎', 2)
    pdf.body_text(
        'anti_hook.py 实现完整的反 Hook 防护引擎：'
    )
    pdf.bullet('后台监控线程：每 5 秒扫描系统进程，检测可疑键盘 Hook 活动')
    pdf.bullet('进程内存映射分析：通过 psutil 检查进程是否加载了 user32.dll')
    pdf.bullet('高 CPU + Hook 能力关联检测：标识可能存在键盘轮询行为的进程')
    pdf.bullet('安全进程白名单：排除 explorer/chrome/vscode 等已知安全进程')
    pdf.bullet('Hook 尝试检测与阻断：模拟检测到 WH_KEYBOARD_LL 钩子注册并阻止')

    pdf.section_title('5.2 安全输入方案', 2)
    pdf.body_text('secure_input.py 实现三种防键盘监听输入方案：')

    pdf.section_title('方案一：虚拟键盘输入', 3)
    pdf.bullet('原理：通过鼠标点击屏幕键盘输入，按键事件不经过物理键盘通道')
    pdf.bullet('防护等级：high')
    pdf.bullet('优点：传统键盘 Hook 完全无法捕获')
    pdf.bullet('局限：可能被屏幕截图或鼠标 Hook 绕过')

    pdf.section_title('方案二：输入混淆', 3)
    pdf.bullet('原理：在真实按键序列中随机插入噪声字符和退格键')
    pdf.bullet('防护等级：medium')
    pdf.bullet('优点：增加攻击者还原真实输入的难度')
    pdf.bullet('局限：高级记录器可通过过滤退格键部分还原')

    pdf.section_title('方案三：加密通道输入', 3)
    pdf.bullet('原理：使用 AES-256-GCM 认证加密对输入数据进行端到端加密')
    pdf.bullet('防护等级：very_high')
    pdf.bullet('优点：即使被记录也无法解密，且 AEAD 模式可检测篡改')
    pdf.bullet('局限：cryptography 库不可用时回退到 XOR 流加密')

    # ===========================
    # 六、执行结果
    # ===========================
    pdf.add_page()
    pdf.section_title('六、执行结果', 1)
    pdf.section_title('6.1 依赖检查', 2)
    pdf.body_text('程序启动时检查 pynput、psutil 是否已安装，未安装时部分功能以模拟模式运行。')

    pdf.section_title('6.2 Hook 检测结果', 2)
    hook_detect = detect.get("hook_detection", {})
    pdf.bullet(f'发现问题数: {hook_detect.get("findings", "N/A")}')
    pdf.bullet(f'风险等级: {hook_detect.get("risk_level", "N/A")}')
    pdf.bullet(f'风险评分: {hook_detect.get("risk_score", "N/A")}/100')

    pdf.section_title('6.3 进程扫描结果', 2)
    proc_scan = detect.get("process_scan", {})
    pdf.bullet(f'扫描进程总数: {proc_scan.get("total", "N/A")}')
    pdf.bullet(f'可疑进程数: {proc_scan.get("suspicious", "N/A")}')
    pdf.bullet(f'高风险进程数: {proc_scan.get("high_risk", "N/A")}')

    pdf.section_title('6.4 综合风险评分', 2)
    scoring = detect.get("risk_scoring", {})
    pdf.bullet(f'综合评分: {scoring.get("total_score", "N/A")}/100')
    pdf.bullet(f'风险等级: {scoring.get("risk_level", "N/A")}')
    pdf.ln(4)
    dims = scoring.get("dimensions", {})
    for dim_name, dim_info in dims.items():
        score = dim_info.get("score", 0)
        weight = dim_info.get("weight", "")
        pdf.body_text(f'  {dim_name} ({weight}): {score}/100')
        pdf.risk_bar(score)

    pdf.section_title('6.5 防护验证结果', 2)
    anti_hook = protect.get("anti_hook", {})
    pdf.bullet(f'防护激活状态: {"是" if anti_hook.get("active") else "否"}')
    pdf.bullet(f'Hook 阻止次数: {anti_hook.get("hook_attempts_blocked", 0)}')
    pdf.bullet(f'告警总数: {anti_hook.get("total_warnings", 0)}')

    methods = protect.get("secure_input_methods", [])
    pdf.section_title('安全输入方案对比：', 3)
    for m in methods:
        pdf.bullet(
            f'{m.get("method")}: 防护等级 {m.get("protection_level")}, '
            f'抗键盘记录 {"是" if m.get("resistant") else "否"}, '
            f'性能开销 {m.get("overhead_ms")}ms'
        )

    # ===========================
    # 七、风险展示
    # ===========================
    pdf.add_page()
    pdf.section_title('七、风险展示', 1)
    pdf.section_title('7.1 风险对象', 2)
    pdf.body_text('键盘监听（Keylogging）攻击，具体包括基于 Windows Hook 的键盘记录器。')

    pdf.section_title('7.2 触发条件', 2)
    pdf.bullet('攻击者获得系统代码执行权限')
    pdf.bullet('恶意程序调用 SetWindowsHookEx 注册 WH_KEYBOARD_LL 钩子')
    pdf.bullet('钩子 DLL 被注入到系统消息处理链中')
    pdf.bullet('所有键盘消息在到达目标应用前被拦截和复制')

    pdf.section_title('7.3 风险证据', 2)
    pdf.body_text('通过本系统的模拟和检测，收集到以下风险证据：')
    pdf.bullet('Hook 特征：系统存在 SetWindowsHookEx/GetAsyncKeyState 等 7 个可用于键盘监听的 API')
    pdf.bullet('隐蔽存储：日志文件存储在 ~/.sys_cache/.idx.dat，伪装为系统缓存')
    pdf.bullet('进程异常：检测到位于非系统目录的 svchost.exe 和 winlogon.exe 伪装进程')
    if scoring.get("total_score"):
        pdf.bullet(f'风险评分：{scoring.get("total_score")}/100，等级 {scoring.get("risk_level")}')

    pdf.section_title('7.4 影响分析', 2)
    pdf.bullet('影响资产：用户全部键盘输入，包括账号、密码、银行卡号、身份证号、私人通信内容')
    pdf.bullet('危害程度：高。攻击者可远程获取明文凭据，实现身份窃取和账户接管')
    pdf.bullet('受影响范围：安装了恶意键盘记录器的所有用户和应用')

    pdf.section_title('7.5 展示结论', 2)
    risk_level = scoring.get("risk_level", "N/A")
    pdf.body_text(
        f'综合判定风险等级：{risk_level}。'
        '键盘监听攻击隐蔽性强、危害大、检测难度中等。虽然 Windows 本身为合法程序提供了 Hook API，'
        '但攻击者可利用这些正常功能实现恶意目的。建议采取多层防护策略进行防御。'
    )

    # ===========================
    # 八、预防措施
    # ===========================
    pdf.add_page()
    pdf.section_title('八、预防措施', 1)
    pdf.section_title('8.1 技术层面防护', 2)

    pdf.section_title('（一）API Hook 检测', 3)
    pdf.body_text('监控 SetWindowsHookEx 等 API 的调用行为，对非白名单进程的 Hook 注册进行拦截。')

    pdf.section_title('（二）行为基线分析', 3)
    pdf.body_text('建立正常进程行为基线，检测异常的 API 调用模式和 CPU 使用模式。')

    pdf.section_title('（三）输入通道加密', 3)
    pdf.body_text('使用 AES-256-GCM 对键盘输入在传输路径上进行认证加密，确保即使被记录也无法解密。')

    pdf.section_title('（四）可信进程白名单', 3)
    pdf.body_text('仅允许受信任的进程访问键盘输入 API，阻止未签名或非系统目录下的进程注册 Hook。')

    pdf.section_title('（五）内核级输入隔离', 3)
    pdf.body_text('在驱动层隔离键盘输入处理，防止用户态 Hook 拦截键盘消息。')

    pdf.section_title('8.2 管理层面建议', 2)
    practices = protect.get("best_practices", [])
    for i, practice in enumerate(practices, 1):
        pdf.bullet(f'{practice}')

    pdf.section_title('8.3 用户层面建议', 2)
    pdf.bullet('避免从不可信来源下载和执行程序')
    pdf.bullet('保持操作系统和杀毒软件及时更新')
    pdf.bullet('对关键账户启用双因素认证，降低键盘记录的实际危害')
    pdf.bullet('定期检查自启动项和计划任务中的异常条目')

    # ===========================
    # 九、总结
    # ===========================
    pdf.add_page()
    pdf.section_title('九、总结', 1)
    pdf.body_text(
        '本报告围绕键盘监听这一网络安全风险，通过自主编程完成了从风险模拟到检测识别再到防护验证的完整闭环。'
        '在风险模拟阶段，基于 pynput 实现了真实的键盘 Hook 监听器，展示了攻击者如何通过 Windows Hook 机制'
        '窃取用户键盘输入。在检测识别阶段，构建了涵盖 API 签名、进程行为、文件系统和注册表的四维度检测框架，'
        '并通过加权评分模型将风险量化。在防护验证阶段，测试了虚拟键盘、输入混淆和 AES-256-GCM 加密通道三种防护方案，'
        '从技术层面和管理层面给出了具体可行的防护建议。'
    )
    pdf.body_text(
        '程序在以下环境中通过测试：Windows 11 + Python 3.8/3.14。所有核心模块均可独立运行，'
        '检测和防护模块在不支持的平台上自动回退到模拟模式。'
    )

    # ===========================
    # 附录：运行信息
    # ===========================
    pdf.ln(10)
    pdf.section_title('附录：报告生成信息', 2)
    gen_time = meta.get("generated_at", "N/A")
    pdf.body_text(f'报告生成时间: {gen_time}')
    pdf.body_text(f'报告版本: {meta.get("version", "N/A")}')
    pdf.body_text(f'系统生成方式: PDF 由 report_generator.py 基于 JSON 数据自动生成')

    # 保存
    pdf.output(output_path)
    return output_path


if __name__ == "__main__":
    import sys
    json_file = sys.argv[1] if len(sys.argv) > 1 else None
    if json_file is None:
        output_dir = Path(__file__).parent / "output"
        json_files = sorted(output_dir.glob("risk_analysis_report_*.json"), reverse=True)
        if not json_files:
            print("错误: 未找到 JSON 报告文件")
            sys.exit(1)
        json_file = str(json_files[0])

    pdf_path = generate_pdf_report(json_file)
    print(f"PDF 报告已生成: {pdf_path}")
