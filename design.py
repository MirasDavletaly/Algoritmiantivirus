"""Дизайн-система окна антивируса: цвета белой и тёмной темы (как в Windows или выбранная в настройках), шрифты,
значки, таблица стилей Qt и общие элементы — плитки бокового меню, крупный знак состояния, карточка, раскрывающийся
блок, пустое состояние, метка уровня.

Элементы не хранят цветов: они берут их из T (текущая тема) при рисовании, а apply() при смене темы пересобирает
палитру и таблицу стилей; то, что окно рисует само (HTML, значки), оно перерисовывает после неё.
"""
from functools import cache
from pathlib import Path
from string import Template

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QFontMetrics, QIcon, QImage, QPainter, QPainterPath, QPalette,
                           QPen, QPixmap, QPolygonF)
from PySide6.QtWidgets import (QAbstractButton, QApplication, QButtonGroup, QCheckBox, QComboBox, QFrame, QHBoxLayout,
                               QLabel,
                               QProxyStyle, QPushButton, QSizePolicy, QSpinBox, QStyle, QStyledItemDelegate,
                               QStyleOptionViewItem, QToolButton, QVBoxLayout, QWidget)

import avcore
from avcore.i18n import Texts

# Белая тема: белое меню и карточки на чуть серой странице. Тёмная — сланцевая: меню темнее страницы, карточки
# светлее её. Контраст текста и подписей на своих фонах — не ниже 4,5:1, белого текста на кнопках — тоже.
LIGHT = {
    "bg": "#F4F6F9", "side": "#FFFFFF", "surface": "#FFFFFF", "surface2": "#F2F4F8", "border": "#E0E5EC",
    "strong": "#C2CAD5", "text": "#141A24", "muted": "#576374", "faint": "#8893A2", "scroll": "#C9D0DA",
    "accent": "#2355D8", "accent_hover": "#1C47B8", "accent_text": "#1E4FCB", "accent_soft": "#E7EDFC",
    "on_accent": "#FFFFFF", "focus": "#2355D8", "nav_sel": "#2355D8", "nav_hover": "#EEF1F6", "ink": "#FFFFFF",
    "safe": "#0F7A55", "safe_soft": "#E2F3EA", "danger": "#C42F2A", "danger_soft": "#FCE8E7",
    "warn": "#8C5400", "warn_soft": "#FFF1D9",
}
DARK = {
    "bg": "#1A202A", "side": "#141922", "surface": "#212834", "surface2": "#29313F", "border": "#313B4B",
    "strong": "#45505F", "text": "#E9EDF3", "muted": "#A0AABA", "faint": "#717D8D", "scroll": "#3C4758",
    "accent": "#3363E3", "accent_hover": "#4373F0", "accent_text": "#94B3FF", "accent_soft": "#1F2C4A",
    "on_accent": "#FFFFFF", "focus": "#94B3FF", "nav_sel": "#3363E3", "nav_hover": "#212835", "ink": "#141922",
    "safe": "#4FCB90", "safe_soft": "#163329", "danger": "#FF7C7C", "danger_soft": "#3C2026",
    "warn": "#F2B84D", "warn_soft": "#3A2E17",
}
CHIPS = {   # уровень → (текст, фон) метки; критично — заливкой, остальные — мягким фоном
    "light": {"CRITICAL": ("#FFFFFF", "#C42F2A"), "HIGH": ("#A52222", "#FBE3E3"), "MEDIUM": ("#7F4D00", "#FFEDCC"),
              "LOW": ("#4F5B6A", "#ECEFF3"), "INFO": ("#4F5B6A", "#ECEFF3")},
    "dark": {"CRITICAL": ("#2A0D0D", "#FF7C7C"), "HIGH": ("#FF9C9C", "#3E2024"), "MEDIUM": ("#F2B84D", "#3A2D15"),
             "LOW": ("#A3AEBB", "#29313F"), "INFO": ("#A3AEBB", "#29313F")},
}
THEMES = Texts({"system": ("Как в Windows", "Same as Windows"), "light": ("Светлая", "Light"), "dark": ("Тёмная", "Dark")})
T = dict(LIGHT, scheme="light")     # текущая тема: apply() меняет её на месте
GLYPH = {"home": "", "scan": "", "threats": "", "quarantine": "", "shield": "",
         "settings": "", "check": "", "info": "", "folder": "", "history": "",
         "warn": "", "bases": "", "sun": "", "moon": ""}
GLYPH.update(bolt="\ue945", drive="\ueda2", power="\ue7e8")    # быстрая и полная проверка, автозапуск
FAMILIES = {"ui": ("Segoe UI Variable Text", "Segoe UI"), "display": ("Segoe UI Variable Display", "Segoe UI"),
            "mono": ("Cascadia Mono", "Consolas", "Courier New"), "icons": ("Segoe Fluent Icons", "Segoe MDL2 Assets")}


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


def is_dark(app: QApplication, theme: str) -> bool:
    """Тёмная ли тема: выбранная в настройках, а «как в Windows» — по «Режиму приложения»."""
    if theme in ("light", "dark"):
        return theme == "dark"
    return app.styleHints().colorScheme() == Qt.ColorScheme.Dark


def apply(app: QApplication, theme: str = "system") -> None:
    """Тема (system — как в Windows, light, dark): токены, шрифт, палитра (для того, что рисует сам стиль) и таблица
    стилей. Выбранную тему получает и Windows (заголовок окна, системные диалоги), «как в Windows» — сбрасывает."""
    theme = theme if theme in THEMES else "system"
    want = {"light": Qt.ColorScheme.Light, "dark": Qt.ColorScheme.Dark}.get(theme, Qt.ColorScheme.Unknown)
    app.styleHints().setColorScheme(want)
    dark = is_dark(app, theme)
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
QLabel#brand { font-family: "$display"; font-size: 15px; font-weight: 700; }
QLabel#title { font-family: "$display"; font-size: 28px; font-weight: 600; }
QLabel#section { font-size: 15px; font-weight: 600; }
QLabel#muted { color: $muted; }
QLabel#caption { color: $muted; font-size: 12px; }
QLabel#mono { font-family: "$mono"; font-size: 12px; color: $muted; }
QLabel#big { font-family: "$display"; font-size: 22px; font-weight: 600; }
QLabel#glyph { font-family: "$icons"; font-size: 18px; }
QFrame#card { background: $surface; border: 1px solid $border; border-radius: 12px; }
QFrame#card QLabel, QFrame#hero QLabel, QFrame#notice QLabel { background: transparent; }
QLabel#cardIcon { font-family: "$icons"; font-size: 16px; color: $accent_text; background: $accent_soft;
                  border-radius: 16px; min-width: 32px; max-width: 32px; min-height: 32px; max-height: 32px; }
QFrame#divider { background: $border; border: none; min-height: 1px; max-height: 1px; }
QFrame#hero { background: transparent; border: none; }
QLabel#heroTitle { font-family: "$display"; font-size: 32px; font-weight: 700; }
QLabel#heroTitle[state="threats"] { color: $danger; }
QLabel#heroTitle[state="warn"] { color: $warn; }
QLabel#heroText { color: $muted; font-size: 15px; }
QLabel#statusTitle { font-size: 17px; font-weight: 600; }
QLabel#statusTitle[state="clean"] { color: $safe; }
QLabel#statusTitle[state="warn"] { color: $warn; }
QFrame#notice { background: $warn_soft; border: none; border-radius: 10px; }
QFrame#notice QLabel#glyph { color: $warn; }
QFrame#notice[kind="info"] { background: $accent_soft; }
QFrame#notice[kind="info"] QLabel#glyph { color: $accent_text; }
QLabel#emptyIcon { font-family: "$icons"; font-size: 44px; color: $faint; }
QLabel#emptyTitle { font-family: "$display"; font-size: 20px; font-weight: 600; }
QLabel#danger { color: $danger; }

QPushButton { background: $surface; color: $text; border: 1px solid $strong; border-radius: 8px; padding: 7px 16px; }
QPushButton:hover { background: $surface2; }
QPushButton:pressed { background: $border; }
QPushButton:disabled { color: $faint; border-color: $border; background: $surface; }
QPushButton:focus { border: 2px solid $focus; padding: 6px 15px; }
QPushButton#primary { background: $accent; color: $on_accent; border: 1px solid $accent; font-weight: 600; }
QPushButton#primary:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton#primary:focus { border: 2px solid $text; }
QPushButton#primary:disabled { background: $surface2; color: $faint; border-color: $border; }
QPushButton#cta, QPushButton#ctaDanger, QPushButton#ctaGhost { border-radius: 10px; padding: 14px 36px;
                                                              font-size: 16px; font-weight: 600; }
QPushButton#cta { background: $accent; color: $on_accent; border: 2px solid $accent; min-width: 340px; }
QPushButton#cta:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton#ctaDanger { background: $danger; color: $ink; border: 2px solid $danger; min-width: 250px; }
QPushButton#ctaGhost { background: transparent; color: $text; border: 2px solid $strong; min-width: 250px; }
QPushButton#ctaGhost:hover { background: $surface2; }
QPushButton#cta:focus, QPushButton#ctaDanger:focus, QPushButton#ctaGhost:focus { border: 2px solid $text; }
QPushButton#cta:disabled, QPushButton#ctaDanger:disabled, QPushButton#ctaGhost:disabled {
    background: $surface2; color: $faint; border-color: $border; }
QPushButton#primary[big="true"] { border-radius: 10px; padding: 11px 28px; font-size: 15px; }
QPushButton#primary[big="true"]:focus { padding: 10px 27px; }
QPushButton#danger { color: $danger; }
QPushButton#danger:disabled { color: $faint; }
QPushButton#link { background: transparent; border: none; color: $accent_text; font-weight: 600; padding: 6px 2px; }
QPushButton#link:hover { color: $accent_hover; text-decoration: underline; }
QPushButton#link:disabled { color: $faint; }
QPushButton#link:focus { border: 2px solid $focus; padding: 4px 0px; }
QPushButton#themeToggle { background: transparent; border: none; border-radius: 8px; color: $muted; font-size: 12px;
                          font-weight: 600; padding: 7px 10px; }
QPushButton#themeToggle:hover { background: $nav_hover; color: $text; }
QPushButton#themeToggle:focus { border: 2px solid $focus; padding: 5px 8px; }
QPushButton#versionLink { background: transparent; border: none; color: $muted; font-size: 12px; padding: 2px 6px; }
QPushButton#versionLink:hover { color: $accent_text; text-decoration: underline; }
QPushButton#versionLink:focus { border: 2px solid $focus; border-radius: 4px; padding: 0px 4px; }
QPushButton#choice { background: $surface; border: 1px solid $border; border-radius: 12px; padding: 0; }
QPushButton#choice:hover { border-color: $strong; }
QPushButton#choice:checked { background: $accent_soft; border: 2px solid $accent; }
QPushButton#choice:focus { border: 2px solid $focus; }
QLabel#choiceTitle { font-size: 16px; font-weight: 600; background: transparent; }
QLabel#choiceText { color: $muted; background: transparent; }
QLabel#tag { color: $accent_text; font-size: 12px; font-weight: 600; background: $accent_soft; border-radius: 9px;
            padding: 1px 8px; }
QLabel#choiceMeta { color: $muted; font-size: 12px; background: transparent; }
QLabel#metaGlyph { font-family: "$icons"; font-size: 12px; color: $muted; background: transparent; }
QLabel#choiceSmall { font-size: 14px; font-weight: 600; background: transparent; }
QLabel#choiceIcon { font-family: "$icons"; font-size: 18px; color: $accent_text; background: $accent_soft;
                    border-radius: 18px; min-width: 36px; max-width: 36px; min-height: 36px; max-height: 36px; }
QLabel#choiceIcon[on="true"] { background: $accent; color: $on_accent; }
QToolButton#disclosure { background: transparent; border: none; color: $accent_text; font-weight: 600;
                         padding: 4px 2px; }
QToolButton#disclosure:hover { color: $accent_hover; }
QToolButton#disclosure:focus { border: 2px solid $focus; border-radius: 4px; }

QLineEdit, QComboBox, QSpinBox { background: $surface; border: 1px solid $strong; border-radius: 8px;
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
QTableWidget { background: $surface; border: 1px solid $border; border-radius: 12px; outline: 0;
               selection-background-color: $accent_soft; selection-color: $text; }
QTableWidget:focus { border-color: $focus; }
QTableWidget::item { padding: 0 10px; border-bottom: 1px solid $surface2; }
QHeaderView { background: transparent; }
QHeaderView::section { background: $surface; color: $muted; border: none; border-bottom: 1px solid $border;
                       padding: 9px 10px; font-size: 12px; font-weight: 600; }
QTableCornerButton::section { background: $surface; border: none; }
QTextBrowser, QPlainTextEdit { background: $surface; border: 1px solid $border; border-radius: 12px;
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
QCheckBox { spacing: 10px; }
QLabel#strong { font-weight: 600; }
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


def is_switch(widget) -> bool:
    return widget is not None and bool(widget.property("switch"))


def switch(text: str) -> QCheckBox:
    """Переключатель «вкл/выкл» для настройки (как в параметрах Windows 11); флажок — для выбора в списке."""
    box = QCheckBox(text)
    box.setProperty("switch", True)
    box.setCursor(Qt.CursorShape.PointingHandCursor)
    return box


def draw_switch(p: QPainter, rect: QRectF, on: bool, enabled: bool, hover: bool) -> None:
    """Дорожка-«пилюля»; выключен — контур и маленький кружок слева, включён — заливка акцентом и кружок справа."""
    track = QRectF(rect.x() + 1, rect.center().y() - 10, 38, 20)
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    if on:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(T["accent_hover" if hover else "accent"] if enabled else T["strong"]))
        p.drawRoundedRect(track, 10, 10)
        p.setBrush(QColor(T["on_accent"] if enabled else T["surface2"]))
        p.drawEllipse(QPointF(track.right() - 10, track.center().y()), 6, 6)
    else:
        edge = T["text" if hover else "muted"] if enabled else T["border"]
        p.setPen(QPen(QColor(edge), 1.5))
        p.setBrush(QColor(T["surface2" if hover and enabled else "surface"]))
        p.drawRoundedRect(track.adjusted(0.75, 0.75, -0.75, -0.75), 9.25, 9.25)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(edge))
        p.drawEllipse(QPointF(track.left() + 10, track.center().y()), 5 if not hover else 5.5, 5 if not hover else 5.5)
    p.restore()


def draw_checkbox(p: QPainter, rect: QRectF, on: bool, mixed: bool, enabled: bool, hover: bool) -> None:
    """Флажок: скруглённый квадрат, отмечен — заливка акцентом и белая галочка; под указателем — темнее."""
    side = min(rect.width(), rect.height()) - 1
    r = QRectF(rect.x() + 0.5, rect.center().y() - side / 2, side, side)
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    if on or mixed:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(T["accent_hover" if hover else "accent"] if enabled else T["strong"]))
        p.drawRoundedRect(r, 5, 5)
        p.setPen(QPen(QColor(T["on_accent"] if enabled else T["surface2"]), 1.8, Qt.PenStyle.SolidLine,
                      Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        x, y, k = r.x(), r.y(), side / 18
        if mixed:
            p.drawLine(QPointF(x + 5 * k, y + 9 * k), QPointF(x + 13 * k, y + 9 * k))
        else:
            p.drawPolyline(QPolygonF([QPointF(x + 4.8 * k, y + 9.3 * k), QPointF(x + 7.8 * k, y + 12.2 * k),
                                      QPointF(x + 13.2 * k, y + 6.2 * k)]))
    else:
        p.setPen(QPen(QColor(T["text" if hover else "muted"] if enabled else T["border"]), 1.4))
        p.setBrush(QColor(T["surface2" if hover and enabled else "surface"]))
        p.drawRoundedRect(r.adjusted(0.7, 0.7, -0.7, -0.7), 4.5, 4.5)
    p.restore()


class Style(QProxyStyle):
    """Fusion, но флажки, переключатели и стрелки (поля чисел, списки, «▸ Подробнее») рисуются цветами темы:
    таблица стилей Qt без картинок их не перекрашивает, а у Fusion в тёмной теме рамка флажка почти не видна."""

    def __init__(self):
        super().__init__("Fusion")

    def pixelMetric(self, metric, option=None, widget=None) -> int:
        PM = QStyle.PixelMetric
        if metric in (PM.PM_IndicatorWidth, PM.PM_IndicatorHeight):
            if is_switch(widget):
                return 40 if metric == PM.PM_IndicatorWidth else 22
            return 18
        return super().pixelMetric(metric, option, widget)

    def drawPrimitive(self, element, option, p: QPainter, widget=None) -> None:
        PE, S = QStyle.PrimitiveElement, QStyle.StateFlag
        arrows = {PE.PE_IndicatorSpinUp: "up", PE.PE_IndicatorArrowUp: "up", PE.PE_IndicatorSpinDown: "down",
                  PE.PE_IndicatorArrowDown: "down", PE.PE_IndicatorArrowRight: "right"}
        enabled = bool(option.state & S.State_Enabled)
        if element == PE.PE_IndicatorCheckBox:
            on, hover = bool(option.state & S.State_On), bool(option.state & S.State_MouseOver)
            if is_switch(widget):
                draw_switch(p, QRectF(option.rect), on, enabled, hover)
            else:
                draw_checkbox(p, QRectF(option.rect), on, bool(option.state & S.State_NoChange), enabled, hover)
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
        C = Qt.AlignmentFlag.AlignHCenter
        lay = QVBoxLayout(self)
        lay.addStretch(1)
        lay.addWidget(self.icon, 0, C)
        lay.addWidget(self.title, 0, C)
        # текст с переносом — между растяжками, а не с выравниванием: иначе раскладка даёт высоту одной строки
        middle = QHBoxLayout()
        middle.addStretch(1)
        middle.addWidget(self.text)
        middle.addStretch(1)
        lay.addLayout(middle)
        if action:
            lay.addWidget(action, 0, C)
        self.text.setAlignment(C)
        self.text.setFixedWidth(460)          # перенос строк считается от этой ширины
        lay.addStretch(2)

    def set(self, title: str, text: str = "") -> None:
        self.title.setText(title)
        self.text.setText(text)


class NavTile(QAbstractButton):
    """Плитка бокового меню: значок над подписью, метка с числом; выбранная залита цветом акцента. Tab — к плитке,
    стрелки вверх и вниз — к соседней, Enter и пробел — открыть."""
    step = Signal(int)

    def __init__(self, text: str, glyph: str):
        super().__init__()
        self.setText(text)
        self.glyph, self.badge = glyph, 0
        self.keyboard = False             # фокус пришёл с клавиатуры: только тогда видна рамка фокуса
        self.setCheckable(True)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setAccessibleName(text)
        self.setFixedHeight(76)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:
        return QSize(128, 76)

    def set_badge(self, n: int) -> None:
        self.badge = n
        self.setAccessibleDescription(f"{n}" if n else "")
        self.update()

    def focusInEvent(self, event) -> None:
        R = Qt.FocusReason
        self.keyboard = event.reason() in (R.TabFocusReason, R.BacktabFocusReason, R.ShortcutFocusReason)
        super().focusInEvent(event)

    def keyPressEvent(self, event) -> None:
        k = event.key()
        if k in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
        elif k in (Qt.Key.Key_Up, Qt.Key.Key_Down):
            self.step.emit(-1 if k == Qt.Key.Key_Up else 1)
        else:
            super().keyPressEvent(event)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(10, 3, -10, -3)
        sel, hover = self.isChecked(), self.underMouse()
        if sel or hover:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(T["nav_sel" if sel else "nav_hover"]))
            p.drawRoundedRect(r, 10, 10)
        if self.hasFocus() and self.keyboard:
            p.setPen(QPen(QColor(T["on_accent" if sel else "focus"]), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(2, 2, -2, -2), 8, 8)
        fg = QColor(T["on_accent"] if sel else T["text"] if hover else T["muted"])
        p.setPen(fg)
        p.setFont(font("icons", 22))
        icon = QRectF(r.left(), r.top() + 11, r.width(), 26)
        p.drawText(icon, Qt.AlignmentFlag.AlignCenter, self.glyph)
        f = font("ui", 13, QFont.Weight.DemiBold if sel else QFont.Weight.Medium)
        p.setFont(f)
        text = QFontMetrics(f).elidedText(self.text(), Qt.TextElideMode.ElideRight, int(r.width()) - 8)
        p.drawText(QRectF(r.left() + 4, r.top() + 42, r.width() - 8, 22),
                   Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop, text)
        if self.badge:
            text = str(self.badge) if self.badge < 100 else "99+"
            bf = font("ui", 11, QFont.Weight.Bold)
            w = max(20, QFontMetrics(bf).horizontalAdvance(text) + 10)
            badge = QRectF(r.center().x() + 8, r.top() + 6, w, 20)
            fg, bg = chip("CRITICAL")
            p.setPen(QPen(QColor(T["nav_sel"] if sel else T["side"]), 2))     # кольцо отделяет метку от значка
            p.setBrush(QColor(bg))
            p.drawRoundedRect(badge, 10, 10)
            p.setPen(QColor(fg))
            p.setFont(bf)
            p.drawText(badge, Qt.AlignmentFlag.AlignCenter, text)
        p.end()


class SideNav(QWidget):
    """Боковое меню из плиток (NavTile): основные — сверху, add(..., bottom=True) — внизу (настройки). Номера плиток
    — по порядку добавления, как страницы в QStackedWidget."""
    currentRowChanged = Signal(int)

    def __init__(self):
        super().__init__()
        self.tiles: list[NavTile] = []
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.group.idToggled.connect(lambda i, on: on and self.currentRowChanged.emit(i))
        self.top, self.bottom = QVBoxLayout(), QVBoxLayout()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        for part in (self.top, self.bottom):
            part.setSpacing(2)
        lay.addLayout(self.top)
        lay.addStretch(1)
        lay.addLayout(self.bottom)

    def add(self, text: str, glyph: str, bottom: bool = False) -> NavTile:
        tile, i = NavTile(text, glyph), len(self.tiles)
        self.group.addButton(tile, i)
        tile.step.connect(lambda d, i=i: self._step(i, d))
        (self.bottom if bottom else self.top).addWidget(tile)
        self.tiles.append(tile)
        return tile

    def _step(self, i: int, d: int) -> None:
        j = (i + d) % len(self.tiles)
        self.tiles[j].setFocus(Qt.FocusReason.TabFocusReason)
        self.setCurrentRow(j)

    def count(self) -> int:
        return len(self.tiles)

    def currentRow(self) -> int:
        return self.group.checkedId()

    def setCurrentRow(self, i: int) -> None:
        self.tiles[i].setChecked(True)

    def badge(self, i: int) -> int:
        return self.tiles[i].badge

    def set_badge(self, i: int, n: int) -> None:
        self.tiles[i].set_badge(n)

    def repaint_tiles(self) -> None:
        for t in self.tiles:
            t.update()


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
        left = option.rect.left() + 10
        if o.features & QStyleOptionViewItem.ViewItemFeature.HasCheckIndicator:     # флажок выбора — слева от метки
            left = style.subElementRect(QStyle.SubElement.SE_ItemViewItemCheckIndicator, o, option.widget).right() + 8
        rect = QRectF(left, option.rect.center().y() - 10.5,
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


def _shield() -> QPainterPath:
    """Контур щита в координатах 64×64."""
    path = QPainterPath()
    path.moveTo(32, 3)
    path.lineTo(58, 12)
    path.cubicTo(58, 38, 48, 52, 32, 61)
    path.cubicTo(16, 52, 6, 38, 6, 12)
    path.closeSubpath()
    return path


def _mark(p: QPainter, mark: str | None) -> None:
    if mark == "!":
        p.drawLine(QPointF(32, 17), QPointF(32, 36))
        p.drawPoint(QPointF(32, 47))
    elif mark == "check":
        p.drawPolyline(QPolygonF([QPointF(20, 32), QPointF(28.5, 40.5), QPointF(44.5, 24)]))


def _canvas(size: int, dpr: float) -> tuple[QPixmap, QPainter]:
    pm = QPixmap(round(size * dpr), round(size * dpr))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    return pm, p


def shield_pixmap(color: str, mark: str | None = "check", size: int = 64, dpr: float = 1.0,
                  ink: str = "#FFFFFF") -> QPixmap:
    """Залитый щит цвета color с галочкой (mark="check"), «!» (mark="!") или пустой — значок трея, меню, карточек."""
    pm, p = _canvas(size, dpr)
    p.scale(size / 64, size / 64)
    p.fillPath(_shield(), QColor(color))
    p.setPen(QPen(QColor(ink), 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    _mark(p, mark)
    p.end()
    return pm


LOGO = Path(avcore.__file__).resolve().parent / "logo.png"     # в сборке — _internal\avcore (antivirus.spec)
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 256)


@cache
def _logo() -> QImage:
    return QImage(str(LOGO))


def logo_pixmap(size: int, dpr: float = 1.0, badge: str | None = None, mark: str | None = None) -> QPixmap:
    """Логотип Algoritmi; badge — кружок этого цвета с отметкой mark в правом нижнем углу (состояние защиты в трее)."""
    pm, p = _canvas(size, dpr)
    px = round(size * dpr)
    p.drawImage(QRectF(0, 0, size, size), _logo().scaled(px, px, Qt.AspectRatioMode.KeepAspectRatio,
                                                          Qt.TransformationMode.SmoothTransformation))
    if badge:
        r = QRectF(size * 0.5, size * 0.5, size * 0.5, size * 0.5)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(badge))
        p.drawEllipse(r)
        p.translate(r.topLeft())
        p.scale(r.width() / 64, r.width() / 64)
        p.setPen(QPen(QColor("#FFFFFF"), 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        _mark(p, mark)
    p.end()
    return pm


def logo_icon(badge: str | None = None, mark: str | None = None) -> QIcon:
    """Значок окна, трея и .exe: логотип в стандартных размерах Windows — мелкие не размыты масштабированием Qt."""
    icon = QIcon()
    for s in ICON_SIZES:
        icon.addPixmap(logo_pixmap(s, 1.0, badge, mark))
    return icon


def shield_badge(color: str, soft: str, mark: str | None = "check", size: int = 168, dpr: float = 1.0) -> QPixmap:
    """Крупный знак состояния на главной: контурный щит с отметкой на мягком круге и тонкое кольцо вокруг."""
    pm, p = _canvas(size, dpr)
    c = QColor(color)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(soft))
    p.drawEllipse(QRectF(0, 0, size, size).adjusted(6, 6, -6, -6))
    ring = QColor(c)
    ring.setAlphaF(0.28)
    p.setPen(QPen(ring, 2))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QRectF(0, 0, size, size).adjusted(1.5, 1.5, -1.5, -1.5))
    p.scale(size / 64, size / 64)
    p.translate(32, 33)
    p.scale(0.56, 0.56)
    p.translate(-32, -32)
    tint = QColor(c)
    tint.setAlphaF(0.14)
    p.fillPath(_shield(), tint)
    p.setPen(QPen(c, 4.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPath(_shield())
    p.setPen(QPen(c, 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    _mark(p, mark)
    p.end()
    return pm


def glyph_icon(glyph: str, color: str, px: int = 16, dpr: float = 1.0) -> QIcon:
    """Значок из шрифта значков (Segoe Fluent Icons / MDL2) цвета color — для кнопок с текстом."""
    pm, p = _canvas(px, dpr)
    p.setPen(QColor(color))
    p.setFont(font("icons", px))
    p.drawText(QRectF(0, 0, px, px), Qt.AlignmentFlag.AlignCenter, glyph)
    p.end()
    return QIcon(pm)
