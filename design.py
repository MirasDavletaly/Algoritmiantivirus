"""Дизайн-система окна антивируса: цвета светлой и тёмной темы (выбирается как в Windows), шрифты, значки, таблица
стилей Qt и общие элементы — карточка, раскрывающийся блок, пустое состояние, пункт бокового меню, метка уровня.

Элементы не хранят цветов: они берут их из T (текущая тема) при рисовании, а apply() при смене темы Windows
пересобирает палитру и таблицу стилей; то, что окно рисует само (HTML, значки), оно перерисовывает после неё.
"""
from string import Template

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QFontMetrics, QPainter, QPainterPath, QPalette, QPen, QPixmap,
                           QPolygonF)
from PySide6.QtWidgets import (QApplication, QComboBox, QFrame, QLabel, QProxyStyle, QPushButton, QSpinBox, QStyle,
                               QStyledItemDelegate, QStyleOptionViewItem, QToolButton, QVBoxLayout, QWidget)

LIGHT = {
    "bg": "#F3F5F8", "side": "#EAEEF3", "surface": "#FFFFFF", "surface2": "#F4F6F9", "border": "#DCE2E9",
    "strong": "#BFC8D3", "text": "#17202B", "muted": "#566373", "faint": "#8A96A3", "scroll": "#C9D0D9",
    "accent": "#1F5FD1", "accent_hover": "#1A51B4", "accent_text": "#1C56BD", "accent_soft": "#E6EDFB",
    "on_accent": "#FFFFFF", "focus": "#1F5FD1", "nav_sel": "#DCE4F0", "nav_hover": "#E1E6ED", "ink": "#FFFFFF",
    "safe": "#11764F", "safe_soft": "#E0F2E9", "danger": "#BF2A2A", "danger_soft": "#FBE7E7",
    "warn": "#8A5300", "warn_soft": "#FFF0D6",
}
DARK = {
    "bg": "#11161C", "side": "#0C1015", "surface": "#191F27", "surface2": "#212833", "border": "#2B3440",
    "strong": "#3D4855", "text": "#E6EBF1", "muted": "#9AA6B4", "faint": "#6F7B89", "scroll": "#3A4552",
    "accent": "#2F6AD8", "accent_hover": "#3B78E7", "accent_text": "#89AFF7", "accent_soft": "#1B2A44",
    "on_accent": "#FFFFFF", "focus": "#89AFF7", "nav_sel": "#1E2733", "nav_hover": "#171E27", "ink": "#11161C",
    "safe": "#4BC791", "safe_soft": "#132E28", "danger": "#FF7B7B", "danger_soft": "#3A1E22",
    "warn": "#F0B457", "warn_soft": "#372B15",
}
CHIPS = {   # уровень → (текст, фон) метки; критично — заливкой, остальные — мягким фоном
    "light": {"CRITICAL": ("#FFFFFF", "#BF2A2A"), "HIGH": ("#A52222", "#FBE3E3"), "MEDIUM": ("#7F4D00", "#FFEDCC"),
              "LOW": ("#4F5B6A", "#ECEFF3"), "INFO": ("#4F5B6A", "#ECEFF3")},
    "dark": {"CRITICAL": ("#2A0D0D", "#FF7B7B"), "HIGH": ("#FF9C9C", "#3E2024"), "MEDIUM": ("#F0B457", "#3A2D15"),
             "LOW": ("#A3AEBB", "#262E39"), "INFO": ("#A3AEBB", "#262E39")},
}
T = dict(LIGHT, scheme="light")     # текущая тема: apply() меняет её на месте
GLYPH = {"home": "", "scan": "", "threats": "", "quarantine": "", "shield": "",
         "settings": "", "check": "", "info": "", "folder": "", "history": ""}
FAMILIES = {"ui": ("Segoe UI Variable Text", "Segoe UI"), "display": ("Segoe UI Variable Display", "Segoe UI"),
            "mono": ("Cascadia Mono", "Consolas", "Courier New"), "icons": ("Segoe Fluent Icons", "Segoe MDL2 Assets")}
BADGE = Qt.ItemDataRole.UserRole + 1        # пункт меню: число на метке (угрозы)
GLYPH_ROLE = Qt.ItemDataRole.UserRole + 2   # пункт меню: значок


def family(kind: str) -> str:
    """Первое установленное семейство шрифтов роли kind (на Windows 10 нет «Segoe UI Variable» — будет «Segoe UI»)."""
    have = set(QFontDatabase.families())
    return next((f for f in FAMILIES[kind] if f in have), FAMILIES[kind][-1])


def font(kind: str = "ui", px: int = 14, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    f = QFont()
    f.setFamilies(list(FAMILIES[kind]))
    f.setPixelSize(px)
    f.setWeight(weight)
    return f


def chip(severity: str) -> tuple[str, str]:
    return CHIPS[T["scheme"]].get(severity, CHIPS[T["scheme"]]["INFO"])


def apply(app: QApplication) -> None:
    """Тема как в Windows: токены, шрифт, палитра (для того, что рисует сам стиль) и таблица стилей."""
    dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    T.clear()
    T.update(DARK if dark else LIGHT, scheme="dark" if dark else "light")
    app.setFont(font("ui", 14))
    app.setPalette(palette())
    app.setStyleSheet(Template(QSS).substitute(T, ui=family("ui"), display=family("display"), mono=family("mono"),
                                               icons=family("icons")))


def palette() -> QPalette:
    p, c = QPalette(), lambda k: QColor(T[k])
    R = QPalette.ColorRole
    for role, key in ((R.Window, "bg"), (R.WindowText, "text"), (R.Base, "surface"), (R.AlternateBase, "surface2"),
                      (R.Text, "text"), (R.Button, "surface"), (R.ButtonText, "text"), (R.Highlight, "accent"),
                      (R.HighlightedText, "on_accent"), (R.ToolTipBase, "surface"), (R.ToolTipText, "text"),
                      (R.PlaceholderText, "faint"), (R.Link, "accent_text"), (R.Light, "surface"),
                      (R.Midlight, "surface2"), (R.Mid, "border"), (R.Dark, "strong"), (R.Shadow, "strong")):
        p.setColor(role, c(key))
    for role in (R.Text, R.WindowText, R.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, c("faint"))
    return p


QSS = """
QWidget { color: $text; }
QFrame#sidebar { background: $side; border: none; border-right: 1px solid $border; }
QLabel#brand { font-family: "$display"; font-size: 16px; font-weight: 600; }
QLabel#title { font-family: "$display"; font-size: 28px; font-weight: 600; }
QLabel#section { font-size: 15px; font-weight: 600; }
QLabel#muted { color: $muted; }
QLabel#caption { color: $muted; font-size: 12px; }
QLabel#mono { font-family: "$mono"; font-size: 12px; color: $muted; }
QLabel#big { font-family: "$display"; font-size: 22px; font-weight: 600; }
QLabel#glyph { font-family: "$icons"; font-size: 18px; }
QFrame#card { background: $surface; border: 1px solid $border; border-radius: 10px; }
QFrame#card QLabel, QFrame#hero QLabel, QFrame#banner QLabel { background: transparent; }
QFrame#divider { background: $border; border: none; min-height: 1px; max-height: 1px; }
QFrame#hero { border-radius: 14px; border: 1px solid $border; background: $surface; }
QFrame#hero[state="clean"] { background: $safe_soft; border-color: $safe_soft; }
QFrame#hero[state="threats"] { background: $danger_soft; border-color: $danger_soft; }
QFrame#hero[state="warn"] { background: $warn_soft; border-color: $warn_soft; }
QFrame#hero[state="none"] { background: $accent_soft; border-color: $accent_soft; }
QLabel#heroTitle { font-family: "$display"; font-size: 30px; font-weight: 600; }
QLabel#heroTitle[state="clean"] { color: $safe; }
QLabel#heroTitle[state="threats"] { color: $danger; }
QLabel#heroTitle[state="warn"] { color: $warn; }
QLabel#statusTitle { font-size: 17px; font-weight: 600; }
QLabel#statusTitle[state="clean"] { color: $safe; }
QLabel#statusTitle[state="warn"] { color: $warn; }
QFrame#banner { background: $warn_soft; border-radius: 10px; }
QFrame#banner QLabel#glyph { color: $warn; }
QLabel#emptyIcon { font-family: "$icons"; font-size: 44px; color: $faint; }
QLabel#emptyTitle { font-family: "$display"; font-size: 20px; font-weight: 600; }
QLabel#danger { color: $danger; }

QPushButton { background: $surface; color: $text; border: 1px solid $strong; border-radius: 6px; padding: 7px 16px; }
QPushButton:hover { background: $surface2; }
QPushButton:pressed { background: $border; }
QPushButton:disabled { color: $faint; border-color: $border; background: $surface; }
QPushButton:focus { border: 2px solid $focus; padding: 6px 15px; }
QPushButton#primary { background: $accent; color: $on_accent; border: 1px solid $accent; font-weight: 600; }
QPushButton#primary:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton#primary:focus { border: 2px solid $text; }
QPushButton#primary:disabled { background: $surface2; color: $faint; border-color: $border; }
QPushButton#danger { color: $danger; }
QPushButton#danger:disabled { color: $faint; }
QPushButton#link { background: transparent; border: none; color: $accent_text; font-weight: 600; padding: 6px 2px; }
QPushButton#link:hover { color: $accent_hover; text-decoration: underline; }
QPushButton#link:focus { border: 2px solid $focus; padding: 4px 0px; }
QPushButton#choice { background: $surface; border: 1px solid $border; border-radius: 12px; padding: 0; }
QPushButton#choice:hover { border-color: $strong; }
QPushButton#choice:checked { background: $accent_soft; border: 2px solid $accent; }
QPushButton#choice:focus { border: 2px solid $focus; }
QLabel#choiceTitle { font-size: 16px; font-weight: 600; background: transparent; }
QLabel#choiceText { color: $muted; background: transparent; }
QLabel#tag { color: $accent_text; font-size: 12px; font-weight: 600; background: transparent; }
QToolButton#disclosure { background: transparent; border: none; color: $accent_text; font-weight: 600;
                         padding: 4px 2px; }
QToolButton#disclosure:hover { color: $accent_hover; }
QToolButton#disclosure:focus { border: 2px solid $focus; border-radius: 4px; }

QLineEdit, QComboBox, QSpinBox { background: $surface; border: 1px solid $strong; border-radius: 6px;
                                 padding: 6px 8px; selection-background-color: $accent; selection-color: $on_accent; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QComboBox:on { border: 2px solid $focus; padding: 5px 7px; }
QComboBox::drop-down { subcontrol-origin: border; subcontrol-position: top right; width: 28px; border: none; }
QSpinBox { padding-right: 26px; }
QSpinBox::up-button, QSpinBox::down-button { subcontrol-origin: border; width: 24px; border: none;
                                             background: transparent; }
QSpinBox::up-button { subcontrol-position: top right; margin: 2px 2px 0 0; }
QSpinBox::down-button { subcontrol-position: bottom right; margin: 0 2px 2px 0; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover { background: $surface2; border-radius: 3px; }
QComboBox QAbstractItemView { background: $surface; border: 1px solid $border; padding: 4px; outline: 0;
                              selection-background-color: $accent_soft; selection-color: $text; }

QListWidget { background: $surface; border: 1px solid $border; border-radius: 8px; padding: 4px; outline: 0; }
QListWidget::item { padding: 6px 8px; border-radius: 4px; }
QListWidget::item:selected { background: $accent_soft; color: $text; }
QListWidget#nav { background: transparent; border: none; padding: 0; }
QTableWidget { background: $surface; border: 1px solid $border; border-radius: 10px; outline: 0;
               selection-background-color: $accent_soft; selection-color: $text; }
QTableWidget:focus { border-color: $focus; }
QTableWidget::item { padding: 0 10px; border-bottom: 1px solid $surface2; }
QHeaderView { background: transparent; }
QHeaderView::section { background: $surface; color: $muted; border: none; border-bottom: 1px solid $border;
                       padding: 9px 10px; font-size: 12px; font-weight: 600; }
QTableCornerButton::section { background: $surface; border: none; }
QTextBrowser, QPlainTextEdit { background: $surface; border: 1px solid $border; border-radius: 10px;
                               padding: 10px 12px; selection-background-color: $accent;
                               selection-color: $on_accent; }
QPlainTextEdit { font-family: "$mono"; font-size: 12px; }
QProgressBar { background: $surface2; border: none; border-radius: 3px; min-height: 6px; max-height: 6px; }
QProgressBar::chunk { background: $accent; border-radius: 3px; }
QSplitter::handle { background: transparent; }
QScrollArea#plain { background: transparent; border: none; }
QScrollArea#plain > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { background: transparent; width: 12px; margin: 2px; }
QScrollBar::handle:vertical { background: $scroll; border-radius: 4px; min-height: 36px; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 2px; }
QScrollBar::handle:horizontal { background: $scroll; border-radius: 4px; min-width: 36px; }
QScrollBar::handle:hover { background: $faint; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QCheckBox { spacing: 8px; }
QStatusBar { background: $bg; color: $muted; }
QStatusBar::item { border: none; }
QToolTip { background: $surface; color: $text; border: 1px solid $border; padding: 5px 8px; }
QMenu { background: $surface; border: 1px solid $border; padding: 4px; }
QMenu::item { padding: 6px 28px 6px 12px; border-radius: 4px; }
QMenu::item:selected { background: $surface2; color: $text; }
QMenu::separator { height: 1px; background: $border; margin: 4px 8px; }
"""


# ---------- элементы

def chevron(p: QPainter, c: QPointF, direction: str, color: QColor, d: float = 3.5) -> None:
    """Стрелка-«галочка» с центром c: up | down | right."""
    pts = {"up": [(-d, d / 2), (0, -d / 2), (d, d / 2)], "down": [(-d, -d / 2), (0, d / 2), (d, -d / 2)],
           "right": [(-d / 2, -d), (d / 2, 0), (-d / 2, d)]}[direction]
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(color, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPolyline(QPolygonF([QPointF(c.x() + x, c.y() + y) for x, y in pts]))
    p.restore()


class Combo(QComboBox):
    """Список со стрелкой цвета темы (таблица стилей Qt со своей рамкой стрелку не рисует)."""

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        p = QPainter(self)
        color = QColor(T["muted" if self.isEnabled() else "faint"])
        chevron(p, QPointF(self.width() - 15, self.height() / 2), "down", color)
        p.end()


class SpinBox(QSpinBox):
    """Поле числа со стрелками цвета темы."""

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        p = QPainter(self)
        color, x, h = QColor(T["muted" if self.isEnabled() else "faint"]), self.width() - 14, self.height()
        chevron(p, QPointF(x, h * 0.32), "up", color, 3)
        chevron(p, QPointF(x, h * 0.68), "down", color, 3)
        p.end()


class Style(QProxyStyle):
    """Fusion, но флажки и стрелки (поля чисел, списки, «▸ Подробнее») рисуются цветами темы: таблица стилей Qt
    без картинок их не перекрашивает, а у Fusion в тёмной теме рамка флажка почти не видна."""

    def __init__(self):
        super().__init__("Fusion")

    def pixelMetric(self, metric, option=None, widget=None) -> int:
        if metric in (QStyle.PixelMetric.PM_IndicatorWidth, QStyle.PixelMetric.PM_IndicatorHeight):
            return 18
        return super().pixelMetric(metric, option, widget)

    def drawPrimitive(self, element, option, p: QPainter, widget=None) -> None:
        PE, S = QStyle.PrimitiveElement, QStyle.StateFlag
        arrows = {PE.PE_IndicatorSpinUp: "up", PE.PE_IndicatorArrowUp: "up", PE.PE_IndicatorSpinDown: "down",
                  PE.PE_IndicatorArrowDown: "down", PE.PE_IndicatorArrowRight: "right"}
        enabled = bool(option.state & S.State_Enabled)
        if element == PE.PE_IndicatorCheckBox:
            on = bool(option.state & (S.State_On | S.State_NoChange))
            side = min(option.rect.width(), option.rect.height()) - 1
            r = QRectF(option.rect.x() + 0.5, option.rect.center().y() - side / 2, side, side)
            p.save()
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            fill = T["accent"] if on and enabled else T["surface2"] if not enabled else T["surface"]
            p.setPen(QPen(QColor(fill if on and enabled else T["faint"]), 1))
            p.setBrush(QColor(fill))
            p.drawRoundedRect(r, 4, 4)
            if on:
                p.setPen(QPen(QColor(T["on_accent"] if enabled else T["faint"]), 2, Qt.PenStyle.SolidLine,
                              Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
                x, y, k = r.x(), r.y(), side / 18
                if option.state & S.State_NoChange:
                    p.drawLine(QPointF(x + 5 * k, y + 9 * k), QPointF(x + 13 * k, y + 9 * k))
                else:
                    p.drawPolyline(QPolygonF([QPointF(x + 4.5 * k, y + 9.5 * k), QPointF(x + 7.5 * k, y + 12.5 * k),
                                              QPointF(x + 13.5 * k, y + 6 * k)]))
            p.restore()
            return
        if element in arrows:
            chevron(p, QRectF(option.rect).center(), arrows[element],
                    option.palette.color(QPalette.ColorRole.ButtonText) if enabled else QColor(T["faint"]))
            return
        super().drawPrimitive(element, option, p, widget)


def label(text: str = "", name: str | None = None, wrap: bool = False, rich: bool = False) -> QLabel:
    """Метка. По умолчанию — только текст: у Qt формат «авто», и строка, похожая на HTML (имя значения реестра,
    командная строка процесса), отрисовалась бы как HTML — например, тег img с сетевым путём UNC заставил бы
    загрузить картинку по сети (подключение SMB, утечка хеша NTLM). HTML — только явно (rich), с экранированием."""
    w = QLabel(text)
    w.setTextFormat(Qt.TextFormat.RichText if rich else Qt.TextFormat.PlainText)
    if name:
        w.setObjectName(name)
    w.setWordWrap(wrap)
    return w


def card(name: str = "card", margins: tuple[int, int, int, int] = (20, 18, 20, 18)) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName(name)
    lay = QVBoxLayout(frame)
    lay.setContentsMargins(*margins)
    lay.setSpacing(10)
    return frame, lay


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("divider")
    return line


def styled(w: QWidget, **props) -> None:
    """Сменить динамические свойства (state=…) и применить стиль заново."""
    for k, v in props.items():
        w.setProperty(k, v)
    w.style().unpolish(w)
    w.style().polish(w)


class Disclosure(QToolButton):
    """«▸ Подробнее»: показывает и прячет body (второстепенное — по щелчку)."""

    def __init__(self, text: str, body: QWidget, opened: bool = False):
        super().__init__()
        self.setObjectName("disclosure")
        self.setText(text)
        self.body = body
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.toggled.connect(self._toggled)
        self.setChecked(opened)
        self._toggled(opened)

    def _toggled(self, on: bool) -> None:
        self.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)
        self.body.setVisible(on)


class EmptyState(QWidget):
    """Пустой список: значок, заголовок, пояснение и, если есть, одно действие."""

    def __init__(self, glyph: str, title: str, text: str = "", action: QPushButton | None = None):
        super().__init__()
        self.icon = label(GLYPH[glyph], "emptyIcon")
        self.title = label(title, "emptyTitle")
        self.text = label(text, "muted", wrap=True)
        lay = QVBoxLayout(self)
        lay.addStretch(1)
        for w in (self.icon, self.title, self.text, *([action] if action else [])):
            lay.addWidget(w, 0, Qt.AlignmentFlag.AlignHCenter)
        self.text.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.text.setFixedWidth(460)          # перенос строк считается от этой ширины
        lay.addStretch(2)

    def set(self, title: str, text: str = "") -> None:
        self.title.setText(title)
        self.text.setText(text)


class NavDelegate(QStyledItemDelegate):
    """Пункт бокового меню: значок, название, метка с числом; выбранный — заливка и полоска цвета акцента."""

    def sizeHint(self, option, index) -> QSize:
        return QSize(option.rect.width(), 42)

    def paint(self, p: QPainter, option, index) -> None:
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(option.rect).adjusted(8, 2, -8, -2)
        sel = bool(option.state & QStyle.StateFlag.State_Selected)
        if sel or option.state & QStyle.StateFlag.State_MouseOver:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(T["nav_sel" if sel else "nav_hover"]))
            p.drawRoundedRect(r, 6, 6)
        if sel:
            p.setBrush(QColor(T["accent"]))
            p.drawRoundedRect(QRectF(r.left(), r.center().y() - 8, 3, 16), 1.5, 1.5)
        if option.state & QStyle.StateFlag.State_HasFocus and option.widget and option.widget.hasFocus():
            p.setPen(QPen(QColor(T["focus"]), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(1, 1, -1, -1), 6, 6)
        p.setPen(QColor(T["text"]))
        p.setFont(font("icons", 16))
        p.drawText(QRectF(r.left() + 14, r.top(), 22, r.height()), Qt.AlignmentFlag.AlignVCenter,
                   index.data(GLYPH_ROLE) or "")
        p.setFont(font("ui", 14, QFont.Weight.DemiBold if sel else QFont.Weight.Normal))
        p.drawText(QRectF(r.left() + 46, r.top(), r.width() - 96, r.height()), Qt.AlignmentFlag.AlignVCenter,
                   index.data())
        if n := index.data(BADGE):
            text = str(n) if n < 100 else "99+"
            f = font("ui", 12, QFont.Weight.Bold)
            w = max(22, QFontMetrics(f).horizontalAdvance(text) + 12)
            badge = QRectF(r.right() - w - 10, r.center().y() - 10, w, 20)
            fg, bg = chip("CRITICAL")
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(bg))
            p.drawRoundedRect(badge, 10, 10)
            p.setPen(QColor(fg))
            p.setFont(f)
            p.drawText(badge, Qt.AlignmentFlag.AlignCenter, text)
        p.restore()


class ChipDelegate(QStyledItemDelegate):
    """Колонка уровня: метка-«таблетка» цвета уровня (имя уровня — в Qt.UserRole элемента, текст — как есть)."""

    def paint(self, p: QPainter, option, index) -> None:
        o = QStyleOptionViewItem(option)
        self.initStyleOption(o, index)
        text, o.text = o.text, ""
        style = option.widget.style() if option.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, o, p, option.widget)
        sev = index.data(Qt.ItemDataRole.UserRole)
        if not sev:
            return
        fg, bg = chip(sev)
        f = font("ui", 12, QFont.Weight.DemiBold)
        rect = QRectF(option.rect.left() + 10, option.rect.center().y() - 10.5,
                      QFontMetrics(f).horizontalAdvance(text) + 20, 22)
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(bg))
        p.drawRoundedRect(rect, 11, 11)
        p.setPen(QColor(fg))
        p.setFont(f)
        p.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        p.restore()

    def sizeHint(self, option, index) -> QSize:
        s = super().sizeHint(option, index)
        return QSize(s.width() + 30, max(s.height(), 32))


def shield_pixmap(color: str, mark: str | None = "check", size: int = 64, dpr: float = 1.0,
                  ink: str = "#FFFFFF") -> QPixmap:
    """Щит цвета color с галочкой (mark="check"), «!» (mark="!") или пустой. Рисуется в координатах 64×64."""
    pm = QPixmap(round(size * dpr), round(size * dpr))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 64, size / 64)
    shield = QPainterPath()
    shield.moveTo(32, 3)
    shield.lineTo(58, 12)
    shield.cubicTo(58, 38, 48, 52, 32, 61)
    shield.cubicTo(16, 52, 6, 38, 6, 12)
    shield.closeSubpath()
    p.fillPath(shield, QColor(color))
    p.setPen(QPen(QColor(ink), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    if mark == "!":
        p.drawLine(32, 16, 32, 36)
        p.drawPoint(32, 48)
    elif mark == "check":
        p.drawPolyline(QPolygonF([QPointF(19, 32), QPointF(28, 41), QPointF(45, 23)]))
    p.end()
    return pm
