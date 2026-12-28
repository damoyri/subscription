#!/usr/bin/env python3
"""
Сбор VPN-конфигов из нескольких источников + проверка, что конфиг РЕАЛЬНО работает.

Как проверяется (для vless / vmess / trojan / ss / hysteria2):
  каждый конфиг поднимается в настоящем ядре Xray как локальный SOCKS-вход,
  через него идёт HTTP-запрос. Приоритет — российские сайты (замер участка
  «сервер -> Россия», ближе к опыту пользователя в РФ), зарубежные — запасные.
  Дополнительно скачивается небольшой файл (ловит «рукопожатие есть, данных нет»).

Платные (секрет PAID_SUB_URL) ТОЖЕ ПРОВЕРЯЮТСЯ и перемешиваются с бесплатными.
«Бесконечные»/открытые (секрет PAID_SUB_URL_2 + URLS) проверяются как бесплатные.
Панели с HWID-защитой (PAID_SUB_URL_NOCHECK) — как есть, без проверки, в начало.

Шапка подписки (#profile-title, #support-url, #announce и т.д.) пишется прямо
в subscription.json над ссылками vless://. Быстрые конфиги сверху и помечены ⚡
(замер до РФ-сайтов с раннера — «вероятно, но не точно», оговорка есть в announce).

Названия на русском; TG-ники и реклама каналов из названий вычищаются.

Защита от поломок:
  - нет ядра / ядро не стартует / у раннера нет интернета -> подписку НЕ трогаем;
  - рабочих меньше MIN_WORKING или ядро массово отвергает конфиги -> не трогаем;
  - платные ссылки заданы, но ничего не скачалось -> не трогаем;
  - общий лимит времени TIME_BUDGET_SEC, все процессы ядра гарантированно убиваются.
"""
import atexit
import base64
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

# ================= НАСТРОЙКИ =================
MAX_CONFIGS = 1000            # сколько конфигов оставить в итоге
OUTPUT_FILE = "subscription.json"
DEAD_FILE = "dead.txt"        # куда сложить отбракованные (для отладки), "" — не писать
CHECK_ENABLED = True          # включить проверку живости
MAX_LATENCY_MS = 6000         # отбрасывать слишком медленные
SORT_BY_LATENCY = True        # быстрые конфиги наверх
RENAME_CONFIGS = True         # переименовать в «🇫🇷 Франция #1»; False = оставить исходные названия
NUMBER_PER_COUNTRY = True     # True: номера заново в каждой стране; False: сквозная нумерация
DEDUP_BY_SERVER = False       # True = не больше одного конфига на host:port
CHECK_HYSTERIA2 = True        # hysteria2/hy2 проверять реальным трафиком (QUIC)
KEEP_UDP_PROTOCOLS = True     # то, что проверить нечем (tuic, wireguard): оставлять как есть
FALLBACK_LEGACY_CHECK = True  # то, что Xray не умеет, проверять по TCP+TLS (иначе — выбрасывать)

# --- реальная проверка через Xray ---
XRAY_PATH = os.environ.get("XRAY_PATH", "")
CHUNK_SIZE = 120              # конфигов на один процесс Xray
PARALLEL_CHUNKS = 3           # сколько процессов Xray одновременно
STARTUP_TIMEOUT = 20.0
TUNNEL_TIMEOUT = 6.0          # таймаут одного запроса через туннель, сек
DOWNLOAD_TIMEOUT = 10.0
REQUIRE_DOWNLOAD = True
MIN_DOWNLOAD_BYTES = 40_000
RETRY_FAILED = True
TIME_BUDGET_SEC = int(os.environ.get("TIME_BUDGET_SEC", 16 * 60))
MAX_TO_CHECK = 6000
MIN_WORKING = 10
MAX_REJECT_SHARE = 0.5
ALLOW_PRIVATE_HOSTS = False

# --- старая проверка (запасная) ---
CONNECT_TIMEOUT = 4.0
TLS_TIMEOUT = 5.0
MAX_WORKERS = 120

# Запросы ЧЕРЕЗ туннель: приоритет — российские сайты (замер «сервер -> Россия»),
# зарубежные — запасные (если РФ-сайт не ответил через этот выход).
TUNNEL_URLS = [
    ("https://ya.ru/", 200),
    ("https://vk.com/", 200),
    ("https://ok.ru/", 200),
    ("https://dzen.ru/", 200),
    ("https://rutube.ru/", 200),
    ("http://cp.cloudflare.com/generate_204", 204),
    ("http://www.gstatic.com/generate_204", 204),
    ("http://detectportal.firefox.com/success.txt", 200),
]
# Самопроверка раннера (без VPN): зарубежные адреса, РФ-сайты могут не пускать иностранные IP.
SELFTEST_URLS = [
    ("http://cp.cloudflare.com/generate_204", 204),
    ("http://www.gstatic.com/generate_204", 204),
    ("http://detectportal.firefox.com/success.txt", 200),
    ("https://www.google.com/generate_204", 204),
]
# Что скачиваем через туннель (>40 КБ, чтобы поймать обрыв после первых пакетов)
DOWNLOAD_URLS = [
    "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
    "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js",
    "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
]

URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-SNI-RU-all.txt",
    "https://raw.githubusercontent.com/zieng2/wl/refs/heads/main/vless_universal.txt",
    "https://etoneya.su/whitelist",
]

# --- платные подписки ---
PAID_ENV_VARS = ("PAID_SUB_URL",)     # секрет 1: платные (ПРОВЕРЯЮТСЯ)
OPEN_ENV_VARS = ("PAID_SUB_URL_2",)   # секрет 2: «бесконечные»/бесплатные (как бесплатные)
PAID_REQUIRED = True
PAID_DEDUP = True

# --- платные теперь проверяются ---
CHECK_PAID = True             # платные тоже проходят реальную проверку, мёртвые удаляются
PAID_NOCHECK_ENV_VARS = ("PAID_SUB_URL_NOCHECK",)  # панели с HWID: как есть, без проверки
SHOW_LATENCY_MS = True        # дописывать «· 213ms» к названиям
KEEP_UNKNOWN_NAMES = True     # непонятные названия («Глушилка» и т.п.) оставлять как есть
FAST_MS = 450                 # порог «быстрого» (замер до РФ-сайтов с раннера)
FAST_MARK = "⚡"

# --- шапка подписки ---
HEADER_TITLE = "🦡 Барсук"                          # имя + число конфигов
HEADER_SUPPORT_URL = "https://t.me/dufu_w"
HEADER_WEB_PAGE_URL = "https://github.com/damoyri/subscription"
HEADER_UPDATE_INTERVAL_HOURS = 1                    # в ЧАСАХ (Render каждый час)
HEADER_ANNOUNCE = True                              # строка статистики под названием
HEADER_USERINFO = True                              # трафик/срок из платных панелей

# --- краткие метки «к чему даёт доступ» на русском (ищутся в исходном названии) ---
SERVICE_TAGS = [
    (r"chat\s*gpt|чат\s*gpt|чатгпт|\bgpt\b|openai", "🤖ГПТ"),
    (r"gemini|гемини|джемини|\bbard\b|бард", "🤖Джемини"),
    (r"claude|клод|клауд|anthropic", "🤖Клод"),
    (r"grok|грок", "🤖Грок"),
    (r"deepseek|дипсик", "🤖ДипСик"),
    (r"copilot|копайлот", "🤖Копилот"),
    (r"perplexity|перплексити", "🤖Перплексити"),
    (r"midjourney|миджорни|\bmj\b", "🤖Миджорни"),
    (r"\bsora\b|сора", "🤖Сора"),
    (r"нейро|\bai\b|искусствен", "🤖Нейро"),
    (r"youtube|ютуб|\byt\b", "▶️Ютуб"),
    (r"netflix|нетфликс", "🎬Нетфликс"),
    (r"discord|дискорд", "💬Дискорд"),
    (r"tiktok|тикток", "🎵ТикТок"),
    (r"instagram|инстаграм|\binsta\b", "📷Инста"),
    (r"spotify|спотифай", "🎧Спотифай"),
    (r"игр|gaming|\bgame", "🎮Игры"),
    (r"торрент|torrent", "🧲Торрент"),
]

UDP_SCHEMES = {"hysteria", "hysteria2", "hy2", "tuic", "wireguard", "warp"}
XRAY_UDP_SCHEMES = {"hysteria2", "hy2"}
SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
# =============================================

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SSL_CTX = ssl.create_default_context()
# TG-ники / ссылки на каналы / «TG: ...» — вычищаем из названий
_TG_NICK_RE = re.compile(
    r"(?:https?://)?(?:t\.me|telegram\.me)/[^\s|]+|@[A-Za-z0-9_]{3,}|(?:тг|tg|telegram|телеграм)\s*[:：]\s*[^\s|]+",
    re.I,
)

class Unsupported(Exception):
    """Конфиг валиден, но проверить его через Xray нельзя."""

class Invalid(Exception):
    """Конфиг заведомо негоден (битый uuid, ключ, порт и т.п.)."""

def log(msg=""):
    print(msg, flush=True)

def warn(msg):
    print(f"::warning::{msg}", flush=True)

# ---------- загрузка ----------
def is_valid_config(line: str) -> bool:
    line = line.strip()
    if not line or line.startswith("#") or len(line) > 8000:
        return False
    return "://" in line

FETCH_UAS = [
    "Mozilla/5.0 (X11; Linux x86_64)",
    "v2rayNG/1.9.5",
    "Happ/3.0.0",
    "v2ray",
    "Karing/1.2.28.3100 platform/android",
    "HiddifyNext",
    "NekoBox/Android/1.4.1 (Prefer ClashMeta Format)",
    "sing-box 1.14.0",
    "mihomo/1.19.28",
    "mihomo.party/v2.0.0 (clash.meta)",
    "ClashMeta",
    "clash-verge",
    "FLClash",
]

def fetch_url(url: str, label: str = "", meta=None) -> list:
    """Скачивает источник. Если панель капризничает — пробует разные User-Agent.
    В meta (если передан) кладёт заголовки ответа (subscription-userinfo и т.п.)."""
    shown = label or url
    for ua in FETCH_UAS:
        content, headers = None, {}
        for attempt in range(1, 3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": ua})
                with urllib.request.urlopen(req, timeout=20) as response:
                    headers = {k.lower(): v for k, v in response.getheaders()}
                    content = response.read(30_000_000).decode("utf-8", errors="ignore")
                break
            except Exception as e:
                print(f"⚠️ Ошибка при скачивании {shown} (UA {ua.split('/')[0]}, попытка {attempt}/2): {e}",
                      file=sys.stderr, flush=True)
                time.sleep(2 * attempt)
        if content is None:
            continue
        stripped = "".join(content.split())
        if "://" not in content and len(stripped) > 40:
            try:
                content = b64decode(stripped).decode("utf-8", errors="ignore")
            except Exception:
                pass
        lines = [l.strip() for l in content.splitlines() if is_valid_config(l)]
        if lines:
            if meta is not None:
                body_headers = {}
                for l in content.splitlines():
                    m = re.match(r"^#([a-zA-Z-]+):\s*(.+)$", l.strip())
                    if m:
                        body_headers[m.group(1).lower()] = m.group(2).strip()
                meta["headers"] = {**body_headers, **headers}
                meta["ua"] = ua
            return lines
    return []

# ---------- парсинг (для запасной проверки/сортировки) ----------
def b64decode(data: str) -> bytes:
    data = data.strip().replace("-", "+").replace("_", "/")
    data += "=" * (-len(data) % 4)
    return base64.b64decode(data)

def parse_config(line: str):
    try:
        scheme = line.split("://", 1)[0].lower()
        rest = line.split("://", 1)[1]
        if scheme == "vmess":
            raw = rest.split("#", 1)[0]
            cfg = json.loads(b64decode(raw).decode("utf-8", errors="ignore"))
            host = str(cfg.get("add", "")).strip()
            port = int(str(cfg.get("port", "0")).strip() or 0)
            tls = str(cfg.get("tls", "")).lower() in ("tls", "reality", "true", "1")
            sni = cfg.get("sni") or cfg.get("host") or host
            return mk(scheme, host, port, tls, sni)
        if scheme in ("ss", "ssr") and "@" not in rest.split("#", 1)[0]:
            raw = rest.split("#", 1)[0]
            decoded = b64decode(raw).decode("utf-8", errors="ignore")
            if "@" in decoded:
                hostport = decoded.rsplit("@", 1)[1]
                host, port = split_hostport(hostport)
                return mk(scheme, host, port, False, None)
            return None
        u = urllib.parse.urlsplit(line)
        host = u.hostname
        port = u.port
        q = urllib.parse.parse_qs(u.query)
        security = (q.get("security", [""])[0] or "").lower()
        tls = security in ("tls", "reality", "xtls") or scheme in ("trojan", "hysteria2", "hy2", "tuic")
        sni = (q.get("sni", [None])[0] or q.get("peer", [None])[0]
               or q.get("host", [None])[0] or host)
        if not port:
            port = 443
        return mk(scheme, host, port, tls, sni)
    except Exception:
        return None

def split_hostport(s: str):
    if s.startswith("["):
        host, _, port = s[1:].partition("]:")
        return host, int(port)
    host, _, port = s.rpartition(":")
    return host, int(port)

def mk(scheme, host, port, tls, sni):
    if not host or not port or port < 1 or port > 65535:
        return None
    return {"scheme": scheme, "host": host, "port": int(port), "tls": bool(tls), "sni": sni}

def get_name(cfg: str) -> str:
    try:
        if cfg.lower().startswith("vmess://"):
            raw = cfg.split("://", 1)[1].split("#", 1)[0]
            return json.loads(b64decode(raw).decode("utf-8", errors="ignore")).get("ps", "")
        if "#" in cfg:
            return urllib.parse.unquote(cfg.split("#", 1)[1])
    except Exception:
        pass
    return ""

def clean_name(name: str) -> str:
    """Убирает TG-ники, ссылки на каналы и «TG: ...», лишние разделители."""
    s = _TG_NICK_RE.sub(" ", name or "")
    s = re.sub(r"\s{2,}", " ", s)
    return s.strip(" -–—|·•/:")

# ---------- названия: флаг + страна по-русски + номер ----------
_COUNTRIES = """
AD Андорра
AE ОАЭ
AF Афганистан
AL Албания
AM Армения
AO Ангола
AR Аргентина
AT Австрия
AU Австралия
AW Аруба
AZ Азербайджан
BA Босния и Герцеговина
BB Барбадос
BD Бангладеш
BE Бельгия
BG Болгария
BH Бахрейн
BM Бермуды
BN Бруней
BO Боливия
BR Бразилия
BS Багамы
BT Бутан
BW Ботсвана
BY Беларусь
BZ Белиз
CA Канада
CH Швейцария
CI Кот-д'Ивуар
CL Чили
CM Камерун
CN Китай
CO Колумбия
CR Коста-Рика
CU Куба
CW Кюрасао
CY Кипр
CZ Чехия
DE Германия
DK Дания
DO Доминикана
DZ Алжир
EC Эквадор
EE Эстония
EG Египет
ES Испания
ET Эфиопия
EU Евросоюз
FI Финляндия
FJ Фиджи
FO Фарерские острова
FR Франция
GB Великобритания
GE Грузия
GG Гернси
GH Гана
GI Гибралтар
GL Гренландия
GP Гваделупа
GR Греция
GT Гватемала
GU Гуам
GY Гайана
HK Гонконг
HN Гондурас
HR Хорватия
HT Гаити
HU Венгрия
ID Индонезия
IE Ирландия
IL Израиль
IM Остров Мэн
IN Индия
IQ Ирак
IR Иран
IS Исландия
IT Италия
JE Джерси
JM Ямайка
JO Иордания
JP Япония
KE Кения
KG Киргизия
KH Камбоджа
KP Северная Корея
KR Южная Корея
KW Кувейт
KY Каймановы острова
KZ Казахстан
LA Лаос
LB Ливан
LI Лихтенштейн
LK Шри-Ланка
LT Литва
LU Люксембург
LV Латвия
LY Ливия
MA Марокко
MC Монако
MD Молдова
ME Черногория
MG Мадагаскар
MK Северная Македония
MM Мьянма
MN Монголия
MO Макао
MQ Мартиника
MT Мальта
MU Маврикий
MV Мальдивы
MX Мексика
MY Малайзия
MZ Мозамбик
NA Намибия
NC Новая Каледония
NG Нигерия
NI Никарагуа
NL Нидерланды
NO Норвегия
NP Непал
NZ Новая Зеландия
OM Оман
PA Панама
PE Перу
PF Французская Полинезия
PG Папуа — Новая Гвинея
PH Филиппины
PK Пакистан
PL Польша
PR Пуэрто-Рико
PS Палестина
PT Португалия
PY Парагвай
QA Катар
RE Реюньон
RO Румыния
RS Сербия
RU Россия
RW Руанда
SA Саудовская Аравия
SC Сейшелы
SD Судан
SE Швеция
SG Сингапур
SI Словения
SK Словакия
SM Сан-Марино
SN Сенегал
SO Сомали
SR Суринам
SV Сальвадор
SY Сирия
TH Таиланд
TJ Таджикистан
TM Туркменистан
TN Тунис
TR Турция
TT Тринидад и Тобаго
TW Тайвань
TZ Танзания
UA Украина
UG Уганда
US США
UY Уругвай
UZ Узбекистан
VA Ватикан
VE Венесуэла
VG Виргинские острова
VN Вьетнам
XK Косово
YE Йемен
ZA ЮАР
ZM Замбия
ZW Зимбабве
"""
COUNTRIES_RU = dict(line.split(" ", 1) for line in _COUNTRIES.strip().splitlines())

_EN_FALLBACK = [
    (r"\b(usa|united states|america)\b", "US"), (r"\b(united kingdom|britain|england)\b", "GB"),
    (r"\bgermany\b", "DE"), (r"\bfrance\b", "FR"), (r"\bnetherlands?\b", "NL"), (r"\bfinland\b", "FI"),
    (r"\bsweden\b", "SE"), (r"\bnorway\b", "NO"), (r"\bdenmark\b", "DK"), (r"\bpoland\b", "PL"),
    (r"\bestonia\b", "EE"), (r"\blatvia\b", "LV"), (r"\blithuania\b", "LT"), (r"\bkazakhstan\b", "KZ"),
    (r"\bturkey\b|\bturkiye\b", "TR"), (r"\bswitzerland\b", "CH"), (r"\baustria\b", "AT"),
    (r"\bitaly\b", "IT"), (r"\bspain\b", "ES"), (r"\bjapan\b", "JP"), (r"\bsingapore\b", "SG"),
    (r"\bhong ?kong\b", "HK"), (r"\bcanada\b", "CA"), (r"\bukraine\b", "UA"), (r"\barmenia\b", "AM"),
    (r"\bisrael\b", "IL"), (r"\bindia\b", "IN"), (r"\bromania\b", "RO"), (r"\bbulgaria\b", "BG"),
    (r"\bczech", "CZ"), (r"\bbelarus\b", "BY"), (r"\bgeorgia\b", "GE"), (r"\buae\b|\bemirates\b", "AE"),
    (r"\brussia\b|росси", "RU"),
]
_FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")

def flag_to_code(flag: str) -> str:
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in flag)

def code_to_flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)

def classify(cfg: str):
    """(группа, ключ сортировки, базовое название).
    Группы: 0 — страны, 1 — Anycast(общий), 2 — неизвестно, 3 — Россия."""
    name = get_name(cfg)
    low = name.lower()
    codes = []
    for fl in _FLAG_RE.findall(name):
        c = flag_to_code(fl)
        if c in COUNTRIES_RU and c not in codes:
            codes.append(c)
    if "anycast" in low or "any-cast" in low:
        label = "🌐 Общий" + "".join(" " + code_to_flag(c) for c in codes)
        return 1, label, label
    if not codes:
        for pattern, c in _EN_FALLBACK:
            if re.search(pattern, low):
                codes = [c]
                break
    if not codes:
        return 2, "", "🌐 Неизвестно"
    code = codes[0]
    label = f"{code_to_flag(code)} {COUNTRIES_RU[code]}"
    if code == "RU":
        return 3, "", label
    return 0, COUNTRIES_RU[code], label

def set_name(cfg: str, name: str) -> str:
    if cfg.lower().startswith("vmess://"):
        try:
            raw = cfg.split("://", 1)[1].split("#", 1)[0]
            j = json.loads(b64decode(raw).decode("utf-8", errors="ignore"))
            j["ps"] = name
            packed = json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return "vmess://" + base64.b64encode(packed).decode()
        except Exception:
            return cfg
    return cfg.split("#", 1)[0] + "#" + urllib.parse.quote(name, safe="")

def service_tag(name: str) -> str:
    """Краткая метка доступа на русском по исходному названию: «· 🤖ГПТ/▶️Ютуб»."""
    low = (name or "").lower()
    tags = [t for rx, t in SERVICE_TAGS if re.search(rx, low)]
    return " · " + "/".join(tags[:2]) if tags else ""

def arrange_and_rename(chosen: list) -> list:
    """chosen: [(задержка, порядок, ссылка)]. Быстрые наверх.
    Страна — по-русски; непонятные названия остаются (без TG-ников); ⚡ = вероятно быстрый."""
    rows = []
    for lat, order, cfg in chosen:
        group, sort_name, label = classify(cfg)
        if 0 < lat < MAX_LATENCY_MS:
            bucket = 0                      # подтверждены реальным трафиком
        elif lat == float("inf"):
            bucket = 2                      # UDP без проверки — в самый конец
        else:
            bucket = 1                      # только TCP+TLS / без проверки — после быстрых
        rows.append((bucket, lat if SORT_BY_LATENCY else 0, order, group, label, cfg, lat))
    rows.sort(key=lambda r: r[:3])
    counters, out = Counter(), []
    for bucket, _, order, group, label, cfg, lat in rows:
        orig = clean_name(get_name(cfg))
        if group == 2 and KEEP_UNKNOWN_NAMES and orig:
            name = orig                     # «Глушилка» и прочие непонятные — как есть (чищенные)
        else:
            counters[label if NUMBER_PER_COUNTRY else ""] += 1
            n = counters[label if NUMBER_PER_COUNTRY else ""]
            name = f"{label} #{n}" if RENAME_CONFIGS else (orig or label)
        name += service_tag(orig)
        if SHOW_LATENCY_MS and 0 < lat < MAX_LATENCY_MS:
            name += f" · {int(lat)}ms"
        if 0 < lat <= FAST_MS:
            name = FAST_MARK + " " + name
        out.append(set_name(cfg, name))
    return out

# ---------- конвертер ссылка -> outbound Xray ----------
def flat_params(query: str) -> dict:
    return {k.lower(): v[0] for k, v in urllib.parse.parse_qs(query).items() if v and v[0] != ""}

def check_host(host):
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        raise Invalid("плохой адрес сервера")
    low = host.lower()
    if not ALLOW_PRIVATE_HOSTS:
        if low == "localhost" or low.endswith(".localhost") or low.endswith(".local"):
            raise Invalid("локальный адрес")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local
                               or ip.is_unspecified or ip.is_reserved or ip.is_multicast):
            raise Invalid("приватный/служебный IP")

def check_port(port):
    if port is None or not (1 <= int(port) <= 65535):
        raise Invalid("порт")
    return int(port)

def build_stream(p: dict, host: str, default_security: str) -> dict:
    net = (p.get("type") or p.get("net") or "tcp").lower()
    if net == "raw":
        net = "tcp"
    sec = (p.get("security") or default_security or "none").lower()
    if sec == "xtls":
        sec = "tls"
    if sec not in ("none", "tls", "reality"):
        raise Unsupported(f"security={sec}")
    stream = {"security": sec}
    if net == "tcp":
        if (p.get("headertype") or "none").lower() not in ("none", ""):
            raise Unsupported("tcp headerType")
        stream["network"] = "tcp"
    elif net == "ws":
        stream["network"] = "ws"
        ws = {"path": p.get("path") or "/"}
        if p.get("host"):
            ws["host"] = p["host"]
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["network"] = "grpc"
        g = {"serviceName": p.get("servicename") or p.get("path") or ""}
        if (p.get("mode") or "").lower() == "multi":
            g["multiMode"] = True
        if p.get("authority"):
            g["authority"] = p["authority"]
        stream["grpcSettings"] = g
    elif net == "httpupgrade":
        stream["network"] = "httpupgrade"
        h = {"path": p.get("path") or "/"}
        if p.get("host"):
            h["host"] = p["host"]
        stream["httpupgradeSettings"] = h
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        x = {"path": p.get("path") or "/"}
        if p.get("host"):
            x["host"] = p["host"]
        if p.get("mode"):
            x["mode"] = p["mode"]
        if p.get("extra"):
            try:
                x["extra"] = json.loads(p["extra"])
            except Exception:
                raise Invalid("xhttp extra не JSON")
        stream["xhttpSettings"] = x
    else:
        raise Unsupported(f"транспорт {net}")

    def truthy(v):
        return str(v).lower() in ("1", "true", "yes")

    if sec == "tls":
        if truthy(p.get("allowinsecure", "")) or truthy(p.get("insecure", "")):
            raise Unsupported("allowInsecure (Xray его больше не поддерживает)")
        if p.get("pcs") or p.get("ech") or p.get("vcn"):
            raise Unsupported("pcs/ech/vcn")
        tls = {}
        sni = p.get("sni") or p.get("peer") or p.get("host") or ""
        if not sni:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                sni = host
        if sni:
            tls["serverName"] = sni
        fp = (p.get("fp") or "").lower()
        if fp and fp != "none":
            tls["fingerprint"] = fp
        if p.get("alpn"):
            tls["alpn"] = [a for a in p["alpn"].split(",") if a]
        stream["tlsSettings"] = tls
    elif sec == "reality":
        pbk = p.get("pbk") or p.get("publickey") or ""
        try:
            if len(b64decode(pbk)) != 32:
                raise ValueError
        except Exception:
            raise Invalid("reality: публичный ключ (pbk)")
        sid = p.get("sid") or p.get("shortid") or ""
        if len(sid) > 16 or len(sid) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", sid):
            raise Invalid("reality: shortId (sid)")
        sni = p.get("sni") or p.get("peer") or host
        r = {
            "serverName": sni,
            "fingerprint": (p.get("fp") or "chrome").lower(),
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": p.get("spx") or "",
        }
        if p.get("pqv"):
            r["mldsa65Verify"] = p["pqv"]
        stream["realitySettings"] = r
    return stream

def _vless_or_trojan(scheme: str, line: str) -> dict:
    u = urllib.parse.urlsplit(line)
    try:
        port = u.port
    except ValueError:
        raise Invalid("порт")
    host = u.hostname
    check_host(host)
    port = check_port(port if port is not None else 443)
    secret = urllib.parse.unquote(u.username or "")
    p = flat_params(u.query)
    if scheme == "vless":
        if not UUID_RE.match(secret):
            raise Invalid("uuid")
        user = {"id": secret, "encryption": p.get("encryption") or "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        return {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": build_stream(p, host, "none"),
        }
    if not secret:
        raise Invalid("пустой пароль trojan")
    return {
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": secret}]},
        "streamSettings": build_stream(p, host, "tls"),
    }

def _vmess(rest: str) -> dict:
    try:
        j = json.loads(b64decode(rest.split("#", 1)[0]).decode("utf-8", errors="ignore"))
    except Exception:
        raise Invalid("vmess: не base64-json")
    host = str(j.get("add", "")).strip()
    check_host(host)
    try:
        port = check_port(int(str(j.get("port", "")).strip()))
    except ValueError:
        raise Invalid("порт")
    uid = str(j.get("id", "")).strip()
    if not UUID_RE.match(uid):
        raise Invalid("uuid")
    net = str(j.get("net") or "tcp").lower()
    p = {
        "type": net,
        "headertype": j.get("type") or "none",
        "host": j.get("host") or "",
        "path": j.get("path") or "",
        "security": "tls" if str(j.get("tls", "")).lower() in ("tls", "true", "1") else "none",
        "sni": j.get("sni") or "",
        "alpn": j.get("alpn") or "",
        "fp": j.get("fp") or "",
        "allowinsecure": j.get("allowInsecure") or j.get("insecure") or "",
    }
    p = {k: str(v) for k, v in p.items() if v not in ("", None)}
    if net == "grpc" and p.get("path"):
        p["servicename"] = p["path"]
    try:
        aid = int(str(j.get("aid") or 0))
    except ValueError:
        aid = 0
    user = {"id": uid, "alterId": aid, "security": str(j.get("scy") or "auto")}
    return {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": build_stream(p, host, "none"),
    }

def _ss(line: str) -> dict:
    body = line.split("://", 1)[1]
    main_part = body.split("#", 1)[0]
    main_part, _, query = main_part.partition("?")
    if "plugin" in query.lower():
        raise Unsupported("ss plugin")
    try:
        if "@" in main_part:
            userinfo, _, hostport = main_part.rpartition("@")
            ui = urllib.parse.unquote(userinfo)
            if ":" not in ui:
                ui = b64decode(ui).decode("utf-8", errors="ignore")
        else:
            dec = b64decode(main_part).decode("utf-8", errors="ignore")
            ui, _, hostport = dec.rpartition("@")
        method, _, password = ui.partition(":")
        host, port = split_hostport(hostport.rstrip("/"))
    except Exception:
        raise Invalid("ss: не разобрать ссылку")
    check_host(host)
    port = check_port(port)
    method = method.lower()
    if method not in SS_METHODS:
        raise Unsupported(f"ss метод {method}")
    if not password:
        raise Invalid("пустой пароль ss")
    return {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]},
    }

def _hysteria2(line: str) -> dict:
    body = line.split("://", 1)[1].split("#", 1)[0]
    main_part, _, query = body.partition("?")
    main_part = main_part.rstrip("/")
    if "@" not in main_part:
        raise Invalid("hysteria2: нет пароля")
    userinfo, _, hostport = main_part.rpartition("@")
    auth = urllib.parse.unquote(userinfo)
    if not auth:
        raise Invalid("hysteria2: пустой пароль")
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        ports = rest[1:] if rest.startswith(":") else ""
    elif ":" in hostport:
        host, _, ports = hostport.rpartition(":")
    else:
        host, ports = hostport, ""
    check_host(host)
    first = re.split(r"[,-]", ports)[0] if ports else "443"
    try:
        port = check_port(int(first))
    except ValueError:
        raise Invalid("порт")
    p = flat_params(query)
    truthy = lambda v: str(v).lower() in ("1", "true", "yes")
    pin = (p.get("pinsha256") or "").replace(":", "").replace(" ", "").lower()
    if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise Unsupported("pinSHA256 в неизвестном формате")
    if (truthy(p.get("insecure", "")) or truthy(p.get("allowinsecure", ""))) and not pin:
        raise Unsupported("insecure=1 без pinSHA256 (Xray убрал allowInsecure)")
    tls = {"alpn": [a for a in (p.get("alpn") or "h3").split(",") if a]}
    sni = p.get("sni") or p.get("peer") or ""
    if not sni:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            sni = host
    if sni:
        tls["serverName"] = sni
    if pin:
        tls["pinnedPeerCertSha256"] = pin
    masks = []
    obfs = (p.get("obfs") or "").lower()
    if obfs:
        if obfs != "salamander" or not p.get("obfs-password"):
            raise Unsupported(f"obfs={obfs}")
        masks.append({"type": "salamander", "settings": {"password": p["obfs-password"]}})
    if p.get("fm"):
        try:
            fm = json.loads(p["fm"])
        except Exception:
            raise Unsupported("fm не JSON")
        if fm:
            udp = fm.get("udp") if isinstance(fm, dict) else None
            if not isinstance(udp, list) or set(fm) - {"udp"}:
                raise Unsupported("fm: неизвестная структура")
            for mask in udp:
                pw = (mask.get("settings") or {}).get("password") if isinstance(mask, dict) else None
                if not (isinstance(mask, dict) and mask.get("type") == "salamander" and pw):
                    raise Unsupported("fm: неизвестная маска")
                item = {"type": "salamander", "settings": {"password": pw}}
                if item not in masks:
                    masks.append(item)
    stream = {"network": "hysteria", "security": "tls", "tlsSettings": tls,
              "hysteriaSettings": {"version": 2, "auth": auth}}
    if masks:
        stream["finalmask"] = {"udp": masks}
    return {
        "protocol": "hysteria",
        "settings": {"version": 2, "address": host, "port": port},
        "streamSettings": stream,
    }

def to_outbound(line: str) -> dict:
    scheme = line.split("://", 1)[0].lower()
    rest = line.split("://", 1)[1]
    if scheme in ("vless", "trojan"):
        return _vless_or_trojan(scheme, line)
    if scheme == "vmess":
        return _vmess(rest)
    if scheme == "ss":
        return _ss(line)
    if scheme in ("hysteria2", "hy2"):
        return _hysteria2(line)
    raise Unsupported(f"протокол {scheme}")

# ---------- пул портов и процессы ядра ----------
_PORT_LOCK = threading.Lock()
_USED_PORTS = set()
_CORES_LOCK = threading.Lock()
_CORES = []

def acquire_ports(n: int) -> list:
    with _PORT_LOCK:
        ports = []
        tries = 0
        while len(ports) < n and tries < n * 50:
            tries += 1
            p = random.randint(20000, 60000)
            if p in _USED_PORTS:
                continue
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", p))
                s.close()
            except OSError:
                continue
            _USED_PORTS.add(p)
            ports.append(p)
        if len(ports) < n:
            release_ports(ports)
            raise RuntimeError("не удалось выделить порты")
        return ports

def release_ports(ports):
    with _PORT_LOCK:
        for p in ports:
            _USED_PORTS.discard(p)

def _kill(proc):
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass

def kill_all_cores():
    with _CORES_LOCK:
        procs = list(_CORES)
    for p in procs:
        _kill(p)

def _on_signal(signum, frame):
    kill_all_cores()
    sys.exit(1)

def find_core() -> str:
    cands = []
    if XRAY_PATH:
        cands.append(XRAY_PATH)
    w = shutil.which("xray")
    if w:
        cands.append(w)
    cands += [os.path.join("xray", "xray"), os.path.join(".", "xray", "xray"), "xray"]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return ""

class CoreInstance:
    """Один процесс Xray с N SOCKS-входами, каждый смотрит в свой outbound."""
    def __init__(self, core: str):
        self.core = core
        self.proc = None
        self.ports = []
        self.dir = ""
        self._err_path = ""

    def start(self, outbounds: list) -> bool:
        self.dir = tempfile.mkdtemp(prefix="xray_chk_")
        try:
            self.ports = acquire_ports(len(outbounds))
        except Exception:
            return False
        inbounds, rules, tagged = [], [], []
        for i, port in enumerate(self.ports):
            inbounds.append({"tag": f"in-{i}", "listen": "127.0.0.1", "port": port,
                             "protocol": "socks", "settings": {"udp": True, "auth": "noauth"}})
            rules.append({"type": "field", "inboundTag": [f"in-{i}"], "outboundTag": f"out-{i}"})
        # ВАЖНО: собираем НОВЫЙ список с тегами и кладём в конфиг именно его
        for i, ob in enumerate(outbounds):
            ob = dict(ob)
            ob["tag"] = f"out-{i}"
            tagged.append(ob)
        # самопроверка конфига: каждое правило должно ссылаться на существующий outbound
        have = {o["tag"] for o in tagged}
        want = {r["outboundTag"] for r in rules}
        if not want.issubset(have):
            return False
        cfg = {"log": {"loglevel": "warning"}, "inbounds": inbounds,
               "outbounds": tagged, "routing": {"domainStrategy": "AsIs", "rules": rules}}
        path = os.path.join(self.dir, "config.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        self._err_path = os.path.join(self.dir, "err.log")
        try:
            errf = open(self._err_path, "wb")
            kwargs = {"start_new_session": True} if os.name == "posix" else {}
            self.proc = subprocess.Popen([self.core, "run", "-c", path],
                                         stdout=errf, stderr=errf, **kwargs)
        except Exception:
            return False
        with _CORES_LOCK:
            _CORES.append(self.proc)
        end = time.monotonic() + STARTUP_TIMEOUT
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                return False
            try:
                s = socket.create_connection(("127.0.0.1", self.ports[0]), timeout=0.5)
                s.close()
                return True
            except OSError:
                time.sleep(0.2)
        return False

    @property
    def error(self) -> str:
        try:
            with open(self._err_path, "rb") as f:
                data = f.read()
            text = re.sub(r"\x1b\[[0-9;]*m", "", data.decode("utf-8", errors="ignore"))
            return " ".join(text.split())[-300:]
        except Exception:
            return ""

    def close(self):
        if self.proc is not None:
            _kill(self.proc)
        release_ports(self.ports)
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)

# ---------- HTTP через SOCKS5 (без сторонних библиотек) ----------
def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("соединение закрыто")
        buf += chunk
    return buf

def http_get_via_socks(port: int, url: str, timeout: float, stop_after=None):
    u = urllib.parse.urlsplit(url)
    host = u.hostname
    https = u.scheme == "https"
    dport = u.port or (443 if https else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    end = time.monotonic() + timeout

    def left():
        r = end - time.monotonic()
        if r <= 0:
            raise TimeoutError("таймаут")
        return r

    raw = socket.create_connection(("127.0.0.1", port), timeout=left())
    s = raw
    try:
        s.settimeout(left())
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise ConnectionError("socks: отказ")
        hb = host.encode("idna")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + dport.to_bytes(2, "big"))
        rep = _recv_exact(s, 4)
        if rep[1] != 0:
            raise ConnectionError(f"socks: код {rep[1]}")
        if rep[3] == 1:
            _recv_exact(s, 4 + 2)
        elif rep[3] == 4:
            _recv_exact(s, 16 + 2)
        else:
            _recv_exact(s, _recv_exact(s, 1)[0] + 2)
        if https:
            s.settimeout(left())
            s = _SSL_CTX.wrap_socket(raw, server_hostname=host)
        req = (f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\n"
               "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: */*\r\n"
               "Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
        s.settimeout(left())
        s.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            s.settimeout(left())
            chunk = s.recv(65536)
            if not chunk:
                raise ConnectionError("обрыв до заголовков ответа")
            buf += chunk
            if len(buf) > 65536:
                raise ValueError("слишком длинные заголовки")
        head, _, body = buf.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        total = len(body)
        while stop_after is not None and total < stop_after:
            s.settimeout(left())
            chunk = s.recv(65536)
            if not chunk:
                break
            total += len(chunk)
        return status, total
    finally:
        for sock in (s, raw):
            try:
                sock.close()
            except Exception:
                pass

def short_err(e: Exception) -> str:
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "таймаут"
    if isinstance(e, ssl.SSLError):
        return "TLS-ошибка внутри туннеля"
    if isinstance(e, ConnectionError):
        return str(e) or "обрыв"
    return type(e).__name__

def check_via_port(port: int, deadline: float):
    last = "нет ответа"
    latency = None
    for url, want in TUNNEL_URLS:
        if time.monotonic() > deadline:
            return False, None, "лимит времени"
        t0 = time.perf_counter()
        try:
            status, _ = http_get_via_socks(port, url, TUNNEL_TIMEOUT)
            if status == want:
                latency = (time.perf_counter() - t0) * 1000
                break
            last = f"код ответа {status}"
        except Exception as e:
            last = short_err(e)
    if latency is None:
        return False, None, f"туннель: {last}"
    if latency > MAX_LATENCY_MS:
        return False, latency, f"медленный: {int(latency)} мс"
    if REQUIRE_DOWNLOAD:
        got, last = 0, "нет ответа"
        for url in DOWNLOAD_URLS:
            if time.monotonic() > deadline:
                return False, None, "лимит времени"
            try:
                status, n = http_get_via_socks(port, url, DOWNLOAD_TIMEOUT, stop_after=MIN_DOWNLOAD_BYTES)
                got = max(got, n)
                if status == 200 and n >= MIN_DOWNLOAD_BYTES:
                    return True, latency, "ok"
                last = f"код {status}, получено {n} байт"
            except Exception as e:
                last = short_err(e)
        return False, latency, f"загрузка: {last}"
    return True, latency, "ok"

# ---------- пакетная проверка ----------
def run_chunk(chunk: list, core: str, deadline: float) -> dict:
    if time.monotonic() > deadline:
        return {i: (False, None, "лимит времени") for i, _, _ in chunk}
    inst = CoreInstance(core)
    try:
        ok = inst.start([ob for _, _, ob in chunk])
        if ok:
            out = {}
            with ThreadPoolExecutor(max_workers=len(chunk)) as pool:
                futs = {pool.submit(check_via_port, port, deadline): idx
                        for (idx, _, _), port in zip(chunk, inst.ports)}
                for fut in as_completed(futs):
                    try:
                        out[futs[fut]] = fut.result()
                    except Exception as e:
                        out[futs[fut]] = (False, None, f"туннель: {short_err(e)}")
            return out
        err = inst.error
    finally:
        inst.close()
    if len(chunk) == 1:
        return {chunk[0][0]: (False, None, f"ядро отвергло конфиг: {err}")}
    mid = len(chunk) // 2
    out = run_chunk(chunk[:mid], core, deadline)
    out.update(run_chunk(chunk[mid:], core, deadline))
    return out

def run_pass(items: list, core: str, deadline: float) -> dict:
    chunks = [items[i:i + CHUNK_SIZE] for i in range(0, len(items), CHUNK_SIZE)]
    results, done = {}, 0
    with ThreadPoolExecutor(max_workers=PARALLEL_CHUNKS) as pool:
        futs = [pool.submit(run_chunk, c, core, deadline) for c in chunks]
        for fut in as_completed(futs):
            try:
                results.update(fut.result())
            except Exception as e:
                warn(f"сбой пакета проверки: {type(e).__name__}: {e}")
            done += 1
            alive = sum(1 for r in results.values() if r[0])
            log(f"   пакетов {done}/{len(chunks)} | проверено {len(results)}/{len(items)} | рабочих {alive}")
    return results

def is_retryable(reason: str) -> bool:
    return reason.startswith("туннель") or reason.startswith("загрузка")

def verify_with_core(items: list, core: str, deadline: float) -> dict:
    results = {}
    pending = items
    passes = 2 if RETRY_FAILED else 1
    for n in range(1, passes + 1):
        if not pending:
            break
        log(f"🔍 Проход {n}/{passes}: проверяем {len(pending)} конфигов через ядро")
        res = run_pass(pending, core, deadline)
        retry = []
        for it in pending:
            r = res.get(it[0], (False, None, "лимит времени"))
            results[it[0]] = r
            if not r[0] and is_retryable(r[2]):
                retry.append(it)
        pending = retry
    return results

def selftest(core: str):
    """Контроль без VPN: ядро стартует и через freedom есть интернет.
    Несколько адресов + 3 попытки — редкий сетевой сбой раннера не останавливает обновление."""
    last_msg = ""
    for attempt in range(1, 4):
        inst = CoreInstance(core)
        try:
            if not inst.start([{"protocol": "freedom", "settings": {}}]):
                last_msg = f"ядро не стартует: {inst.error}"
                time.sleep(3 * attempt)
                continue
            port = inst.ports[0]
            errs, tunnel_ok = [], False
            for url, want in SELFTEST_URLS:
                try:
                    status, _ = http_get_via_socks(port, url, TUNNEL_TIMEOUT)
                    if status == want:
                        tunnel_ok = True
                        break
                    errs.append(f"{url}: код {status}")
                except Exception as e:
                    errs.append(f"{url}: {short_err(e)}")
            if not tunnel_ok:
                direct = False
                try:
                    with urllib.request.urlopen(SELFTEST_URLS[0][0], timeout=8) as r:
                        direct = r.status == 204
                except Exception:
                    pass
                last_msg = ("у раннера нет интернета даже напрямую: " if not direct
                            else "ядро не пропускает трафик наружу: ") + "; ".join(errs)
                time.sleep(3 * attempt)
                continue
            download_ok = not REQUIRE_DOWNLOAD
            if REQUIRE_DOWNLOAD:
                for url in DOWNLOAD_URLS:
                    try:
                        status, n = http_get_via_socks(port, url, DOWNLOAD_TIMEOUT, stop_after=MIN_DOWNLOAD_BYTES)
                        if status == 200 and n >= MIN_DOWNLOAD_BYTES:
                            download_ok = True
                            break
                    except Exception:
                        pass
            return True, "ok", download_ok
        finally:
            inst.close()
    return False, last_msg, False

# ---------- запасная проверка (TCP + TLS) ----------
def check_alive(info: dict):
    host, port = info["host"], info["port"]
    start = time.perf_counter()
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except Exception:
        return None
    try:
        if info["tls"]:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sock.settimeout(TLS_TIMEOUT)
            with ctx.wrap_socket(sock, server_hostname=info["sni"] or host) as ssock:
                if ssock.version() not in ("TLSv1.2", "TLSv1.3"):
                    return None
        return (time.perf_counter() - start) * 1000
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass

def legacy_check_many(items: list) -> dict:
    out = {}
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futs = {}
        for idx, cfg in items:
            info = parse_config(cfg)
            if not info:
                out[idx] = None
                continue
            futs[pool.submit(check_alive, info)] = idx
        for fut in as_completed(futs):
            try:
                out[futs[fut]] = fut.result()
            except Exception:
                out[futs[fut]] = None
    return out

# ---------- вывод ----------
def write_summary(lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass

def write_atomic(path: str, text: str):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)

def link_key(cfg: str) -> str:
    if cfg.lower().startswith("vmess://"):
        try:
            j = json.loads(b64decode(cfg.split("://", 1)[1].split("#", 1)[0]).decode("utf-8", errors="ignore"))
            j.pop("ps", None)
            return "vmess://" + json.dumps(j, sort_keys=True, ensure_ascii=False)
        except Exception:
            pass
    base = cfg.split("#", 1)[0]
    try:
        u = urllib.parse.urlsplit(base)
        if u.query:
            q = sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
            base = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, urllib.parse.urlencode(q), ""))
    except Exception:
        pass
    return base

# ---------- шапка подписки ----------
def _b64s(text: str) -> str:
    return "base64:" + base64.b64encode(text.encode("utf-8")).decode()

def merge_userinfo(userinfos: list) -> str:
    up = down = total = expire = 0
    found = False
    for ui in userinfos:
        vals = {}
        for part in ui.split(";"):
            if "=" in part:
                k, _, v = part.strip().partition("=")
                try:
                    vals[k.strip()] = int(float(v.strip()))
                except ValueError:
                    pass
        if not vals:
            continue
        found = True
        up += vals.get("upload", 0)
        down += vals.get("download", 0)
        total += vals.get("total", 0)
        expire = max(expire, vals.get("expire", 0))
    if not found:
        return ""
    s = f"upload={up}; download={down}; total={total}"
    if expire:
        s += f"; expire={expire}"
    return s

def build_headers(total, paid_alive, paid_total, free_alive, free_total, unchecked, userinfos) -> list:
    from datetime import datetime, timedelta, timezone
    msk = datetime.now(timezone.utc) + timedelta(hours=3)
    lines = [
        "#profile-title: " + _b64s(f"{HEADER_TITLE} | {total} конфигов"),
        f"#profile-update-interval: {HEADER_UPDATE_INTERVAL_HOURS}",
        "#support-url: " + HEADER_SUPPORT_URL,
        "#profile-web-page-url: " + HEADER_WEB_PAGE_URL,
    ]
    if HEADER_ANNOUNCE:
        parts = [f"📦 всего: {total}"]
        if paid_total:
            parts.append(f"💎 {paid_alive}/{paid_total}")
        parts.append(f"🆓 {free_alive}/{free_total}")
        if unchecked:
            parts.append(f"❔ без проверки: {unchecked}")
        parts.append("🕒 " + msk.strftime("%d.%m %H:%M МСК"))
        parts.append("⚡ — быстрый (вероятно, но не точно: замер до РФ-сайтов с раннера)")
        lines.append("#announce: " + _b64s(" | ".join(parts)))
    if HEADER_USERINFO:
        ui = merge_userinfo(userinfos)
        if ui:
            lines.append("#subscription-userinfo: " + ui)
    return lines

# ---------- источники из env ----------
def urls_from_env(var_names) -> list:
    out, seen = [], set()
    for var in var_names:
        for u in re.split(r"[\s,;]+", (os.environ.get(var) or "").strip()):
            if u.startswith(("http://", "https://")) and u not in seen:
                seen.add(u)
                out.append((var, u))
    return out

def fetch_paid():
    """Скачивает платные подписки. Возвращает (ссылки, статистика по источникам, userinfo-строки).
    Сами URL в лог не печатаем — в них токен."""
    sources = urls_from_env(PAID_ENV_VARS)
    if not sources:
        log("💎 Платные источники не заданы (секрет PAID_SUB_URL пуст)")
        return [], [], []
    out, seen, stats, userinfos = [], set(), [], []
    for n, (var, url) in enumerate(sources, 1):
        label = f"💎 платный #{n}"
        log(f"💎 Скачиваем платный источник: {label}")
        meta = {}
        fetched = fetch_url(url, label=label, meta=meta)
        log(f"   Найдено {len(fetched)} конфигов")
        keys = set()
        for cfg in fetched:
            k = link_key(cfg)
            keys.add(k)
            if PAID_DEDUP and k in seen:
                continue
            seen.add(k)
            out.append(cfg)
        stats.append({"label": label, "total": len(fetched), "keys": keys})
        ui = (meta.get("headers") or {}).get("subscription-userinfo", "")
        if ui:
            userinfos.append(ui)
    if CHECK_PAID:
        log(f"💎 Платных всего: {len(out)} — проверяются реальным трафиком вместе с остальными")
    else:
        log(f"💎 Платных всего: {len(out)} — без проверки, в начало")
    return out, stats, userinfos

def main():
    try:
        sys.stdout.reconfigure(line_buffering=True)
        resource_raise = __import__("resource")
        soft, hard = resource_raise.getrlimit(resource_raise.RLIMIT_NOFILE)
        resource_raise.setrlimit(resource_raise.RLIMIT_NOFILE, (min(hard, 65536), hard))
    except Exception:
        pass
    atexit.register(kill_all_cores)
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    t_start = time.monotonic()

    # 1. уже имеющиеся конфиги (строки шапки с # отбрасываются сами)
    existing = []
    if os.path.exists(OUTPUT_FILE):
        try:
            with open(OUTPUT_FILE, "r", encoding="utf-8") as f:
                existing = [l.strip() for l in f if is_valid_config(l)]
            log(f"📖 Загружено из {OUTPUT_FILE}: {len(existing)}")
        except Exception as e:
            print(f"⚠️ Ошибка чтения {OUTPUT_FILE}: {e}", file=sys.stderr)

    # 1.5 платные подписки
    paid, paid_stats, userinfos = fetch_paid()
    if PAID_REQUIRED and urls_from_env(PAID_ENV_VARS) and not paid:
        warn("Платные источники заданы, но ни один не отдал конфиги — подписку не трогаем")
        return 0
    paid_keys = {link_key(c) for c in paid}

    # панели, которые не отдают конфиги скрипту (HWID и т.п.): как есть, без проверки, в начало
    paid_nocheck, seen_nc = [], set(paid_keys)
    for n, (var, url) in enumerate(urls_from_env(PAID_NOCHECK_ENV_VARS), 1):
        label = f"💎 без проверки #{n}"
        log(f"💎 Скачиваем {label}")
        meta = {}
        fetched = fetch_url(url, label=label, meta=meta)
        log(f"   Найдено {len(fetched)} конфигов")
        for cfg in fetched:
            k = link_key(cfg)
            if k in seen_nc:
                continue
            seen_nc.add(k)
            paid_nocheck.append(cfg)
        ui = (meta.get("headers") or {}).get("subscription-userinfo", "")
        if ui:
            userinfos.append(ui)
    nocheck_keys = {link_key(c) for c in paid_nocheck}

    # 2. открытые/«бесконечные» источники + статистика по каждому
    open_urls = []
    for u in list(URLS) + [u for _, u in urls_from_env(OPEN_ENV_VARS)]:
        if u not in open_urls:
            open_urls.append(u)
    downloaded, open_stats = [], []
    for url in open_urls:
        log(f"📥 Скачиваем: {url}")
        fetched = fetch_url(url)
        log(f"   Найдено {len(fetched)} конфигов")
        u = urllib.parse.urlsplit(url)
        label = "🆓 " + u.netloc + "/" + u.path.rsplit("/", 1)[-1][:28]
        open_stats.append({"label": label, "total": len(fetched), "keys": {link_key(c) for c in fetched}})
        downloaded.extend(fetched)
    if not downloaded:
        warn("Ни один открытый источник не отдал конфиги — проверяем только то, что уже в подписке")

    # 3. платные первыми (побеждают в дедупе), затем свежие открытые, затем старые из файла
    combined, seen, seen_servers = [], set(nocheck_keys), set()
    for cfg in paid + downloaded + existing:
        k = link_key(cfg)
        if k in seen:
            continue
        seen.add(k)
        if DEDUP_BY_SERVER:
            info = parse_config(cfg)
            if info:
                key = (info["host"], info["port"])
                if key in seen_servers:
                    continue
                seen_servers.add(key)
        combined.append(cfg)
    if len(combined) > MAX_TO_CHECK:
        warn(f"Конфигов {len(combined)} — проверяем только первые {MAX_TO_CHECK}")
        combined = combined[:MAX_TO_CHECK]
    log(f"\n📊 Всего уникальных конфигов: {len(combined)} (из них платных: {len(paid)})")

    if not combined and not paid_nocheck:
        warn("Конфигов нет — файл не трогаем")
        return 0

    # 4. проверка
    if not CHECK_ENABLED:
        public = [c for c in combined if link_key(c) not in paid_keys]
        public = public[:max(0, MAX_CONFIGS - len(paid) - len(paid_nocheck))]
        final = paid_nocheck + paid + public
        headers = build_headers(len(final), len(paid), len(paid), len(public), len(public), len(paid_nocheck), userinfos)
        write_atomic(OUTPUT_FILE, "".join(l + "\n" for l in headers + final))
        log(f"✅ Проверка выключена, сохранено {len(final)} в {OUTPUT_FILE}")
        return 0

    core = find_core()
    if not core:
        warn("Ядро Xray не найдено (XRAY_PATH) — подписку не трогаем")
        return 0
    log(f"🧩 Ядро: {core}")
    ok, msg, download_ok = selftest(core)
    if not ok:
        warn(f"Контрольная проверка не пройдена: {msg} — подписку не трогаем")
        return 0
    log("✅ Контроль: ядро работает, интернет у раннера есть")
    global REQUIRE_DOWNLOAD
    if REQUIRE_DOWNLOAD and not download_ok:
        warn("Тестовый файл не скачивается даже напрямую с раннера — шаг загрузки отключён, "
             "проверяется только ответ через туннель")
        REQUIRE_DOWNLOAD = False

    deadline = t_start + TIME_BUDGET_SEC
    t0 = time.perf_counter()

    def keep_unchecked_udp(idx, cfg, why):
        if KEEP_UDP_PROTOCOLS:
            udp_items.append((idx, cfg))
        else:
            dead.append((cfg, f"udp-протокол, проверка невозможна: {why}"))

    xray_items, legacy_items, udp_items, dead = [], [], [], []
    paid_unchecked = []  # платные при CHECK_PAID=False
    for idx, cfg in enumerate(combined):
        scheme = cfg.split("://", 1)[0].lower()
        is_udp = scheme in UDP_SCHEMES
        if not CHECK_PAID and link_key(cfg) in paid_keys:
            paid_unchecked.append((0.0, idx, cfg))
            continue
        if is_udp and not (CHECK_HYSTERIA2 and scheme in XRAY_UDP_SCHEMES):
            keep_unchecked_udp(idx, cfg, scheme)
            continue
        try:
            xray_items.append((idx, cfg, to_outbound(cfg)))
        except Invalid as e:
            dead.append((cfg, f"невалидный: {e}"))
        except Unsupported as e:
            if is_udp:
                keep_unchecked_udp(idx, cfg, str(e))
            elif FALLBACK_LEGACY_CHECK and parse_config(cfg):
                legacy_items.append((idx, cfg))
            else:
                dead.append((cfg, f"не проверить: {e}"))
        except Exception as e:
            dead.append((cfg, f"ошибка разбора: {type(e).__name__}"))
    hy_items = [it for it in xray_items if it[1].split("://", 1)[0].lower() in XRAY_UDP_SCHEMES]
    log(f"🗂 К реальной проверке: {len(xray_items)} (hysteria2: {len(hy_items)}) | "
        f"по TCP+TLS: {len(legacy_items)} | UDP без проверки: {len(udp_items)} | сразу отброшено: {len(dead)}")

    alive = []   # (latency, order, cfg)
    rejected = 0
    if xray_items:
        results = verify_with_core(xray_items, core, deadline)
        for idx, cfg, _ in xray_items:
            r = results.get(idx, (False, None, "лимит времени"))
            if r[0]:
                alive.append((r[1], idx, cfg))
            else:
                dead.append((cfg, r[2]))
                if r[2].startswith("ядро отвергло"):
                    rejected += 1
    real_alive = len(alive)

    # страховка: если не прошёл НИ ОДИН hysteria2 — скорее всего UDP с раннера не ходит
    if hy_items:
        hy_cfgs = {it[1] for it in hy_items}
        hy_alive = sum(1 for a in alive if a[2] in hy_cfgs)
        log(f"🛰 hysteria2: проверено {len(hy_items)}, рабочих {hy_alive}")
        if len(hy_items) >= 5 and hy_alive == 0:
            warn(f"Ни один из {len(hy_items)} hysteria2 не прошёл проверку — похоже, UDP с раннера недоступен. "
                 "Оставляю их без проверки")
            dead = [(c, r) for c, r in dead if c not in hy_cfgs]
            for idx, cfg, _ in hy_items:
                keep_unchecked_udp(idx, cfg, "hysteria2: проверка не сработала ни у одного")

    tcp_alive = 0
    if legacy_items:
        log(f"🔍 Запасная проверка TCP+TLS: {len(legacy_items)} конфигов")
        lat = legacy_check_many([(i, c) for i, c in legacy_items])
        for idx, cfg in legacy_items:
            if lat.get(idx) is None:
                dead.append((cfg, "нет ответа (TCP/TLS)"))
            else:
                tcp_alive += 1
                alive.append((float(MAX_LATENCY_MS), idx, cfg))
    alive.extend(paid_unchecked)

    elapsed = time.perf_counter() - t0
    reasons = Counter(r.split(":")[0] for _, r in dead)
    log(f"\n✅ Рабочих (реальный трафик): {real_alive} | по TCP+TLS: {tcp_alive} | "
        f"❌ Отброшено: {len(dead)} | ⏱ {elapsed:.0f} с")
    for reason, n in reasons.most_common():
        log(f"   • {reason}: {n}")
    lats = sorted(a[0] for a in alive if 0 < a[0] < MAX_LATENCY_MS)
    if lats:
        log(f"⚡ Лучшее время запроса: {int(lats[0])} мс | медиана: {int(lats[len(lats) // 2])} мс")

    # статистика по источникам: сразу видно, дохнут ли платные
    alive_keys = {link_key(c) for _, _, c in alive} | {link_key(c) for _, c in udp_items}
    all_stats = paid_stats + open_stats
    log("\n📈 По источникам (живых/всего):")
    for s in all_stats:
        s["alive"] = sum(1 for k in s["keys"] if k in alive_keys)
        log(f"   {s['label']}: {s['alive']}/{s['total']}")
    paid_found = sum(s["total"] for s in paid_stats)
    paid_alive_cnt = sum(s["alive"] for s in paid_stats)
    free_found = sum(s["total"] for s in open_stats)
    free_alive_cnt = sum(s["alive"] for s in open_stats)
    if paid_found and paid_alive_cnt == 0:
        warn("Все платные конфиги не прошли проверку — они уйдут из подписки")

    if DEAD_FILE:
        try:
            with open(DEAD_FILE, "w", encoding="utf-8") as f:
                for cfg, reason in dead:
                    f.write(f"# {reason}\n{cfg}\n")
        except Exception as e:
            warn(f"Не удалось записать {DEAD_FILE}: {e}")

    summary = ["### Проверка подписки", "",
               f"- 💎 Платных живых/всего: **{paid_alive_cnt}/{paid_found}** (+{len(paid_nocheck)} без проверки)",
               f"- ✅ Рабочих (реальный трафик): **{real_alive}**",
               f"- 🟡 По TCP+TLS: {tcp_alive}",
               f"- ❔ UDP без проверки: {len(udp_items)}",
               f"- ❌ Отброшено: {len(dead)}", "",
               "| Источник | Живых/всего |", "|---|---|"]
    summary += [f"| {s['label']} | {s['alive']}/{s['total']} |" for s in all_stats]
    summary += ["", "| Причина отсева | Кол-во |", "|---|---|"]
    summary += [f"| {r} | {n} |" for r, n in reasons.most_common()]
    write_summary(summary)

    # 5. защита от «обнуления» подписки
    if time.monotonic() > deadline:
        warn(f"Лимит времени {TIME_BUDGET_SEC} с исчерпан — часть конфигов не проверена")
    if xray_items and rejected / len(xray_items) > MAX_REJECT_SHARE and len(xray_items) >= 20:
        warn(f"Ядро отвергло {rejected} из {len(xray_items)} конфигов — вероятно, изменился формат "
             "настроек Xray. Подписку не трогаем, см. dead.txt")
        return 0
    if len(alive) + len(paid_nocheck) < MIN_WORKING:
        warn(f"Рабочих всего {len(alive)} (< {MIN_WORKING}) — похоже на сбой проверки. Подписку не трогаем")
        return 0

    # 6. сборка: все вместе, быстрые наверх; платные не выделены (только в статистике)
    alive.sort(key=lambda x: x[0])
    rows = alive + [(float("inf"), idx, cfg) for idx, cfg in udp_items]
    chosen = rows[:max(0, MAX_CONFIGS - len(paid_nocheck))]
    final = paid_nocheck + arrange_and_rename(chosen)
    unchecked_cnt = len(udp_items) + len(paid_nocheck)
    headers = build_headers(len(final), paid_alive_cnt, paid_found, free_alive_cnt, free_found, unchecked_cnt, userinfos)
    log(f"✂️ Оставлено: {len(chosen)} (лимит {MAX_CONFIGS}) + {len(paid_nocheck)} без проверки")
    write_atomic(OUTPUT_FILE, "".join(l + "\n" for l in headers + final))
    log(f"✅ Сохранено в {OUTPUT_FILE}: {len(final)} конфигов + шапка ({len(headers)} строк)")
    return 0

if __name__ == "__main__":
    try:
        code = main()
    except SystemExit:
        raise
    except Exception as e:
        warn(f"Непредвиденная ошибка: {type(e).__name__}: {e} — подписку не трогаем")
        import traceback
        traceback.print_exc()
        code = 0
    kill_all_cores()
    sys.exit(code)
