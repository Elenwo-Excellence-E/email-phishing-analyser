#!/usr/bin/env python3
"""
Rule-based email phishing indicator analyser.

Usage:
    python email_detector_v2.py email1.eml [email2.eml ...]
    python email_detector_v2.py samples/            (analyses every .eml in a folder)
    python email_detector_v2.py email1.eml --json   (machine-readable output)
    python email_detector_v2.py email1.eml --config my_company.json

Organisation settings (your domains, supplier domains, approved third parties) live in a
JSON config file, not in this script. Without one, organisation-specific checks such as
spoofing and look-alike detection are switched off. Copy config.example.json to
config.local.json (private, git-ignored) and edit it; config.json holds the sample organisation.

The script never opens attachments, runs macros or visits URLs.
Indicators are evidence for a human reviewer, not proof of phishing.
"""

__version__ = "0.2.0"

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

# Organisation settings. These start EMPTY and are filled from a JSON config file by
# load_config() (see config.example.json). Keeping them out of the code means the same
# script protects any company: only the config changes.
TRUSTED_ORG_DOMAINS = []             # your genuine domains
APPROVED_THIRD_PARTY_DOMAINS = []    # vendors allowed to send for you from their own domains
TRUSTED_LINK_DOMAINS = []            # extra external domains whose links are normal
RECEIVING_SERVER_IDS = []            # authserv-id your own mail server writes; [] = trust topmost
ORG_NAMES = []                       # names people use for your organisation
TRUSTED_VENDOR_DOMAINS = {}          # supplier name -> verified supplier domain
CONFIG_SOURCE = "none (built-in defaults: organisation checks are OFF)"

FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "proton.me", "protonmail.com", "icloud.com", "freemail.example",
}

# Two-part public suffixes, so "shop.com.ng" is treated as registrable "shop.com.ng".
MULTIPART_SUFFIXES = {
    "com.ng", "org.ng", "gov.ng", "edu.ng", "net.ng",
    "co.uk", "org.uk", "co.za", "com.au",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "gq", "tk", "cf", "ml", "ga",
}

MACRO_EXTENSIONS = {
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam",
    ".pptm", ".potm", ".ppsm", ".ppam",
}
EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1",
    ".lnk", ".iso", ".img", ".jar", ".hta", ".msi", ".wsf", ".com", ".dll",
}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".ace"}
WEB_EXTENSIONS = {".html", ".htm", ".svg", ".shtml"}
DOUBLE_EXTENSION = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|lnk|iso|zip|hta)$",
    re.I,
)

SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Weak (LOW) signals are common in ordinary mail and often travel together, so many of them
# adding up is not strong evidence. Together they can never contribute more than this.
LOW_POINTS_CAP = 10

# Findings that come from SPF/DKIM/DMARC headers. evaluate.py scores a "content only" view
# without them, because public mail collections rarely keep those headers.
AUTH_CODES = {"TRUSTED_DOMAIN_SPOOF", "AUTH_NOT_PASSED", "DKIM_NOT_ALIGNED",
              "AUTH_HEADER_UNTRUSTED", "NO_AUTH_RESULTS"}

# Headers that mailing-list software adds. List mail legitimately rewrites the Reply-To,
# Return-Path and Message-ID, so those differences mean nothing there.
LIST_HEADERS = ("List-Id", "List-Post", "Mailing-List", "X-Mailing-List", "X-BeenThere",
                "X-Mailman-Version", "X-ML-Name")

# Any one of these puts the email in HIGH RISK regardless of the numeric score.
CRITICAL_CODES = {
    "TRUSTED_DOMAIN_SPOOF", "LOOKALIKE_SENDER_DOMAIN", "BEC_PATTERN",
    "PAYMENT_REDIRECTION", "MACRO_INSTRUCTION",
}

# File extensions that must not be mistaken for a top-level domain in link text.
FILE_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "txt", "zip", "rar",
    "html", "htm", "png", "jpg", "jpeg", "gif", "exe", "msi", "docm", "xlsm", "json",
}

# Characters used to hide or disguise words from keyword filters.
ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff\u00ad\u180e"
ZERO_WIDTH_TABLE = dict.fromkeys(map(ord, ZERO_WIDTH_CHARS))
HIDDEN_IN_WORD = re.compile(r"(?<=\w)[\u200b\u200c\u2060\ufeff\u180e](?=\w)")
CONFUSABLES = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0501": "d", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X",
    # Greek
    "\u03bf": "o", "\u039f": "O", "\u0391": "A", "\u0392": "B", "\u0395": "E",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
    # Latin small capitals, used to disguise names such as "McAfee"
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e", "\ua730": "f",
    "\u0262": "g", "\u029c": "h", "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l",
    "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o", "\u1d18": "p", "\u0280": "r", "\ua731": "s",
    "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u028f": "y", "\u1d22": "z",
}
CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)


# --------------------------------------------------
# CONFIG FILE
# --------------------------------------------------

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CONFIG_LISTS = ("trusted_org_domains", "approved_third_party_domains",
                 "trusted_link_domains", "receiving_server_ids", "org_names")
_CONFIG_KEYS = set(_CONFIG_LISTS) | {"trusted_vendor_domains"}


def _clean_domain(value, field):
    if not isinstance(value, str):
        raise ValueError("%s: every entry must be text, found %r" % (field, value))
    domain = value.strip().lower().rstrip(".")
    if domain.startswith("@"):
        domain = domain[1:]
    if not _DOMAIN_RE.match(domain):
        raise ValueError("%s: '%s' is not a valid domain name (write it like example.com, "
                         "with no http://, no path and no spaces)" % (field, value))
    return domain


def load_config(path):
    """Load organisation settings from JSON. Validates everything BEFORE changing anything,
    so a bad file can never leave the detector half-configured."""
    global CONFIG_SOURCE
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError("%s is not valid JSON (%s). Look for a missing comma, quote or "
                         "bracket near that position." % (path, exc))
    if not isinstance(data, dict):
        raise ValueError("%s must contain a JSON object { ... }" % path)
    data = {k: v for k, v in data.items() if not k.startswith("_")}  # "_comment" keys are allowed
    unknown = sorted(set(data) - _CONFIG_KEYS)
    if unknown:
        raise ValueError("%s: unknown setting(s) %s. Valid settings: %s"
                         % (path, ", ".join(unknown), ", ".join(sorted(_CONFIG_KEYS))))

    clean = {}
    for key in _CONFIG_LISTS:
        value = data.get(key, [])
        if not isinstance(value, list):
            raise ValueError("%s: '%s' must be a list like [\"a\", \"b\"]" % (path, key))
        if key == "org_names":
            names = []
            for name in value:
                if not isinstance(name, str) or len(name.strip()) < 3:
                    raise ValueError("org_names: each name needs at least 3 characters, "
                                     "found %r" % (name,))
                names.append(name.strip().lower())
            clean[key] = names
        else:
            clean[key] = [_clean_domain(v, key) for v in value]

    vendors = data.get("trusted_vendor_domains", {})
    if not isinstance(vendors, dict):
        raise ValueError("%s: 'trusted_vendor_domains' must be an object like "
                         "{\"swiftfuel\": \"swiftfuel.example\"}" % path)
    clean_vendors = {}
    for name, domain in vendors.items():
        if not re.fullmatch(r"[a-z0-9-]{3,}", str(name).strip().lower()):
            raise ValueError("trusted_vendor_domains: name '%s' must be 3+ letters/digits "
                             "(for example 'swiftfuel')" % name)
        clean_vendors[str(name).strip().lower()] = _clean_domain(domain, "trusted_vendor_domains")

    if not clean["trusted_org_domains"]:
        raise ValueError("%s: trusted_org_domains must list at least one of your genuine "
                         "domains" % path)
    unsafe = [d for d in clean["trusted_org_domains"] + clean["approved_third_party_domains"]
              + list(clean_vendors.values()) + clean["trusted_link_domains"]
              if d in FREEMAIL_DOMAINS or d in URL_SHORTENERS]
    if unsafe:
        raise ValueError("%s: %s is a public webmail or URL-shortener domain; trusting it "
                         "would treat every stranger on it as genuine" % (path, unsafe[0]))
    seen = {}
    for field, domains in (("trusted_org_domains", clean["trusted_org_domains"]),
                           ("approved_third_party_domains", clean["approved_third_party_domains"]),
                           ("trusted_vendor_domains", list(clean_vendors.values()))):
        for d in domains:
            if d in seen and seen[d] != field:
                raise ValueError("%s: %s is listed in both %s and %s; each domain belongs "
                                 "in exactly one list" % (path, d, seen[d], field))
            seen[d] = field

    # Everything is valid: apply in place so existing references stay correct.
    TRUSTED_ORG_DOMAINS[:] = clean["trusted_org_domains"]
    APPROVED_THIRD_PARTY_DOMAINS[:] = clean["approved_third_party_domains"]
    TRUSTED_LINK_DOMAINS[:] = clean["trusted_link_domains"]
    RECEIVING_SERVER_IDS[:] = clean["receiving_server_ids"]
    ORG_NAMES[:] = clean["org_names"]
    TRUSTED_VENDOR_DOMAINS.clear()
    TRUSTED_VENDOR_DOMAINS.update(clean_vendors)
    CONFIG_SOURCE = str(path)
    return CONFIG_SOURCE


def reset_config():
    """Return to the empty built-in defaults (used by tests)."""
    global CONFIG_SOURCE
    for target in (TRUSTED_ORG_DOMAINS, APPROVED_THIRD_PARTY_DOMAINS, TRUSTED_LINK_DOMAINS,
                   RECEIVING_SERVER_IDS, ORG_NAMES):
        target[:] = []
    TRUSTED_VENDOR_DOMAINS.clear()
    CONFIG_SOURCE = "none (built-in defaults: organisation checks are OFF)"


def find_default_config():
    """Pick a config automatically. In each place (current folder, then next to this script)
    config.local.json wins over config.json. Keep your REAL organisation settings in
    config.local.json: the project's .gitignore keeps that file out of version control."""
    here = Path(__file__).resolve().parent
    for folder in (Path.cwd(), here):
        for name in ("config.local.json", "config.json"):
            if (folder / name).is_file():
                return folder / name
    return None


def configure(explicit_path=None):
    """Load the explicit config, or a default config.json if one exists. Returns a message.
    Also loads brands.json, so a mistake in it stops the program with a clear message."""
    try:
        load_brands()
    except FileNotFoundError:
        print("WARNING: brands.json not found, so brand-impersonation checks are OFF.", file=sys.stderr)
    if explicit_path:
        return "Config loaded: " + load_config(explicit_path)
    found = find_default_config()
    if found:
        return "Config loaded: " + load_config(found)
    return ("WARNING: no config file found. Organisation-specific checks (domain spoofing, "
            "look-alike domains, display-name claims) are OFF. Copy config.example.json to "
            "config.json and edit it, or pass --config.")


# --------------------------------------------------
# TEXT-PATTERN RULES
# --------------------------------------------------

def phrase_regex(terms):
    """Compile phrases into one regex with word boundaries and flexible spacing.

    Word boundaries stop "sue" matching "issue" and "wire" matching "wireless".
    """
    parts = [r"\b" + re.escape(t).replace(r"\ ", r"\s+") + r"\b" for t in terms]
    return re.compile("|".join(parts), re.I)


URGENCY = phrase_regex([
    "urgent", "urgently", "immediately", "today", "asap", "right away",
    "tomorrow", "by close of business", "act now", "final notice", "last chance",
])
URGENCY_DEADLINES = [
    re.compile(r"\b(?:by|before|no later than)\s+"
               r"(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b", re.I),
    re.compile(r"\bwithin\s+(?:\d+|one|two|three|twelve)\s*(?:hours?|hrs?|h|days?)\b", re.I),
    re.compile(r"\b\d+\s*-?\s*hour\s+deadline\b", re.I),
]
SECRECY = phrase_regex([
    "keep this between us", "do not tell anyone", "don't tell anyone",
    "keep this confidential", "strictly confidential", "don't discuss this",
    "do not discuss this", "cannot take calls", "can't take calls",
    "unable to take calls", "do not call", "don't call me", "no calls",
])
FINANCIAL = phrase_regex([
    "transfer", "payment", "bank account", "wire", "invoice", "funds", "money",
    "refund", "compensation", "reimbursement", "claim amount", "pay now",
    "delivery fee", "customs fee", "custom fee", "card payment", "payment card",
    "processing fee", "late fee", "gift card", "gift cards",
])
AMOUNT = re.compile(r"(?:\bngn|₦|\busd|\$|\beur|€|\bgbp|£)\s?\d[\d,\.]*|\bnaira\b", re.I)

# Each group is (label shown in the report, regex).
PAYMENT_CHANGE_GROUPS = [
    ("bank-detail change", phrase_regex([
        "new bank details", "updated bank details", "change of bank details",
        "change in bank details", "new bank account", "updated bank account",
        "new account details", "updated account details", "new beneficiary",
        "change of beneficiary", "beneficiary details have changed",
        "moved to a new bank", "changed banks", "new bank",
    ])),
    ("instruction to pay a different account", re.compile(
        r"\b(?:pay|transfer|send)\b.{0,100}\bnew (?:bank )?account\b"
        r"|\b(?:use|into|to) the new account\b|\bdifferent account\b"
        r"|\bnew payment instructions\b|\bupdated payment instructions\b"
        r"|\bredirect(?:ing)? (?:the )?payment\b", re.I | re.S)),
    ("instruction to delete or replace old payment details", phrase_regex([
        "delete the old details", "delete old details", "delete the old bank details",
        "discard the old account details", "stop using the old account",
        "replace the old bank details", "remove the previous bank details",
    ])),
    ("changed remittance or account instructions", re.compile(
        r"\b(?:remittance|payment|bank|banking)\s+(?:account|details|instructions)\s+"
        r"(?:has|have)\s+(?:been\s+)?(?:changed|updated|moved)\b"
        r"|\bupdated\s+where\s+we\s+(?:receive|accept)\s+(?:payments?|remittances?)\b"
        r"|\bnew\s+(?:remittance|payment)\s+(?:instructions|details|account)\b", re.I)),
]
ACCOUNT_THREAT = phrase_regex([
    # English, cloud-storage scams
    "photos and videos will be deleted", "photos and videos will be removed",
    "your photos will be deleted", "your photos will be removed",
    "account has been flagged", "your cloud id has been locked", "cloud id has been locked",
    # German
    "ihr konto wurde gesperrt", "wir haben ihr konto gesperrt", "ihr konto ist gesperrt",
    "ihr konto wird gesperrt", "ihr konto wurde eingeschränkt", "konto wurde gesperrt",
    # Portuguese
    "sua conta foi suspensa", "sua conta foi bloqueada", "sua conta foi limitada",
    "sua conta será suspensa", "sua conta será bloqueada", "sua conta será encerrada",
    # Spanish
    "su cuenta ha sido suspendida", "su cuenta ha sido bloqueada", "su cuenta ha sido limitada",
    "su cuenta será suspendida", "su cuenta será bloqueada",
    # French
    "votre compte a été suspendu", "votre compte a été bloqué", "votre compte a été limité",
    "votre compte sera suspendu", "votre compte sera bloqué",
    # Italian
    "il tuo account è stato sospeso", "il tuo account è stato bloccato", "il tuo account è stato limitato",
    "account will be suspended", "access will be suspended", "account will be locked",
    "access will be revoked", "account will be disabled", "account has been locked",
    "account has been suspended", "account deactivated", "account terminated",
    "admin access will be suspended", "access will be terminated",
])
CREDENTIAL_LURE = phrase_regex([
    # English, cloud-storage scams
    "cloud storage is full", "storage is full", "storage is almost full", "icloud storage is full",
    # German
    "bestätigen sie ihre identität", "bestätigen sie ihr konto", "bestätigen sie ihre daten",
    "verifizieren sie ihr konto", "ihr abonnement läuft ab",
    # Portuguese
    "verifique sua conta", "confirme seus dados", "atualize seus dados", "confirme sua identidade",
    # Spanish
    "verifique su cuenta", "confirme su identidad", "actualice sus datos", "confirme sus datos",
    # French
    "vérifiez votre compte", "confirmez votre identité", "votre abonnement expire",
    "mettez à jour vos informations",
    # Italian
    "verifica il tuo account", "conferma la tua identità", "aggiorna i tuoi dati",
    "secure your account", "verify your account", "verify your identity",
    "confirm your password", "confirm your credentials", "enter your password",
    "enter your pin", "one-time password", "otp", "unusual sign-in",
    "sign-in from a new device", "review sign-in activity", "password expires",
    "re-validate your mailbox", "revalidate your mailbox", "verify your mailbox",
    "update your mailbox", "mailbox quota", "mailbox storage", "mailbox is full",
    "mailbox is at", "storage quota",
])
MACRO_INSTRUCTIONS = phrase_regex([
    "enable content", "enable macro", "enable macros", "turn on macros",
    "disable protected view", "click enable editing",
])
LEGAL_PRESSURE = phrase_regex([
    "take legal action", "face legal action", "legal action against you", "legal action against us",
    "sue you", "sue us", "file a lawsuit", "lawsuit against you", "lawsuit against us",
    "court action against you", "report you to the authorities", "post reviews",
    "publish negative reviews",
])
PARCEL_FEE = phrase_regex([
    "delivery fee", "customs fee", "custom fee", "custom and delivery fee",
    "parcel is on hold", "package is on hold", "unpaid delivery fee",
    "unpaid customs fee", "pay the delivery fee", "pay customs",
])
PARCEL_THREAT = phrase_regex([
    "return to sender", "returned to sender", "parcel will be destroyed",
    "package will be destroyed", "parcel may be destroyed",
    "package may be destroyed", "delivery will be cancelled",
    "shipment will be cancelled",
])
GENERIC_GREETING = phrase_regex([
    "dear customer", "dear user", "dear client", "dear valued customer",
    "dear sir/madam", "dear account holder", "to whom it may concern",
])

CREDENTIAL_PATH = re.compile(
    r"/(?:log-?in|sign-?in|verify|verification|authenticate|password|reset|security-check)\b", re.I)
PAYMENT_PATH = re.compile(r"/(?:card|payment|pay|checkout|billing)(?:/|$|\?)", re.I)


# --------------------------------------------------
# HTML HELPERS
# --------------------------------------------------

SENSITIVE_FIELD = re.compile(r"pass|pwd|\bpin\b|card|cvv|cvc|ssn|otp|security.?code", re.I)


class LinkExtractor(HTMLParser):
    """Collects (visible text, href) pairs and every <form>, noting whether it asks for a
    password, card number or similar sensitive field."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []          # [{"action": str, "sensitive": bool}]
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a":
            self._href = (attributes.get("href") or "").strip() or None
            self._text = []
        elif tag == "form":
            self.forms.append({"action": (attributes.get("action") or "").strip(), "sensitive": False})
        elif tag == "input" and self.forms:
            kind = (attributes.get("type") or "").lower()
            name = " ".join(str(attributes.get(k) or "") for k in ("name", "id", "placeholder"))
            if kind == "password" or SENSITIVE_FIELD.search(name):
                self.forms[-1]["sensitive"] = True

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(("".join(self._text).strip(), self._href))
            self._href = None
            self._text = []


class HtmlTextExtractor(HTMLParser):
    """Turns an HTML body into plain text so keyword rules also cover HTML-only email."""

    SKIP = {"script", "style", "head"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html_text):
    extractor = HtmlTextExtractor()
    extractor.feed(html_text)
    return "".join(extractor.parts)


# --------------------------------------------------
# DOMAIN / URL HELPERS
# --------------------------------------------------

def normalise_text(value):
    """Strip invisible characters and fold look-alike letters so phrase rules still match."""
    value = unicodedata.normalize("NFKC", value.translate(ZERO_WIDTH_TABLE))
    return value.translate(CONFUSABLE_TABLE)


def obfuscation_counts(raw):
    """(invisible characters inside words, words mixing Latin with look-alike letters)."""
    hidden = len(HIDDEN_IN_WORD.findall(raw))
    mixed = 0
    for word in re.findall(r"\w+", raw):
        if any(ch in CONFUSABLES for ch in word) and any("a" <= ch.lower() <= "z" for ch in word):
            mixed += 1
    return hidden, mixed


def show(value):
    """Make invisible characters visible when printing."""
    return "".join("<U+%04X>" % ord(c) if c in ZERO_WIDTH_CHARS else c for c in value)


def get_domain(address):
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip("<>").lower().rstrip(".")


def get_url_host(value):
    """Return a normalised hostname from an absolute HTTP(S) URL, else ''."""
    value = value.strip().strip("<>()[]{}.,;")
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return ""
        return parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError):
        return ""


def visible_text_host(text):
    """Hostname shown to the reader, with or without a scheme ('www.bank.com')."""
    text = text.strip()
    host = get_url_host(text)
    if host:
        return host
    if re.fullmatch(r"(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/\S*)?", text, re.I):
        if text.split("/")[0].rsplit(".", 1)[-1].lower() in FILE_EXTENSIONS:
            return ""  # 'invoice.pdf' is a file name, not a web address
        return get_url_host("http://" + text)
    return ""


def in_domains(domain, domains):
    return any(domain == d or domain.endswith("." + d) for d in domains)


def is_trusted_domain(domain):
    return in_domains(domain, TRUSTED_ORG_DOMAINS)


def registrable(domain):
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTIPART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain


def matched_phrases(regexes, text, limit=4):
    """The short phrases that triggered a wording rule, so a reviewer can see WHY it fired."""
    if not isinstance(regexes, (list, tuple)):
        regexes = [regexes]
    found = []
    for rx in regexes:
        for m in rx.finditer(text):
            phrase = " ".join(m.group(0).lower().split())[:40]
            if phrase and phrase not in found:
                found.append(phrase)
            if len(found) >= limit:
                return found
    return found


def quoted(phrases):
    return ", ".join("'" + p + "'" for p in phrases)


def is_ip_host(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a"})


def normalise_label(label):
    label = normalise_text(label).lower().translate(_HOMOGLYPHS)
    label = label.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[-_.]", "", label)


def reference_labels():
    """Name -> list of genuine domains, for every name we want to protect."""
    refs = {}
    for domain in TRUSTED_ORG_DOMAINS:
        refs[registrable(domain).split(".")[0]] = [domain]
    for name in ORG_NAMES:
        refs[name.lower()] = list(TRUSTED_ORG_DOMAINS)
    for name, domain in TRUSTED_VENDOR_DOMAINS.items():
        refs[name.lower()] = [domain.lower()]
    return refs


def find_lookalike(domain):
    """Return (protected_name, genuine_domain, reason) if `domain` imitates a protected name."""
    if not domain or is_trusted_domain(domain) \
            or in_domains(domain, APPROVED_THIRD_PARTY_DOMAINS + TRUSTED_LINK_DOMAINS):
        return None
    reg_labels = registrable(domain).split(".")
    label = reg_labels[0]
    sub_labels = domain.split(".")[: -len(reg_labels)]
    n_label = normalise_label(label)
    for name, genuine in reference_labels().items():
        if in_domains(domain, genuine):
            continue
        n_name = normalise_label(name)
        if label == name:
            reason = "same name under a different domain suffix"
        elif n_label == n_name:
            reason = "differs only by hyphens or look-alike characters"
        elif len(n_name) >= 6 and n_name in n_label:
            reason = f"embeds '{name}' inside a different domain name"
        elif len(n_name) >= 6 and SequenceMatcher(None, n_label, n_name).ratio() >= 0.88:
            reason = "spelling is very close to the genuine name"
        elif len(n_name) >= 6 and n_name in normalise_label("".join(sub_labels)):
            reason = f"uses '{name}' as a sub-domain of an unrelated domain"
        else:
            continue
        return name, genuine[0], reason
    return None


# --------------------------------------------------
# MESSAGE PARSING
# --------------------------------------------------

def extract_message_parts(message):
    plain_text, html_text, attachments = "", "", []
    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        content_type = part.get_content_type()

        if filename or disposition == "attachment":
            attachments.append({
                "filename": filename or "(filename not supplied)",
                "content_type": content_type,
                "disposition": disposition or "not specified",
                "size": len(part.get_payload(decode=True) or b""),
            })
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        if content_type == "text/plain":
            plain_text += "\n" + content
        elif content_type == "text/html":
            html_text += "\n" + content
    return plain_text, html_text, attachments


def extract_links(plain_text, html_text):
    """Return ([(visible, target), ...], [form actions])."""
    links, forms = [], []
    if html_text:
        parser = LinkExtractor()
        parser.feed(html_text)
        links.extend(parser.links)
        forms = parser.forms

    # Explicitly labelled pairs used in the training samples.
    visibles = re.findall(r"(?im)^\s*Link text:\s*(https?://\S+)", plain_text)
    targets = re.findall(r"(?im)^\s*Real target:\s*(https?://\S+)", plain_text)
    links.extend((v.strip(), t.strip()) for v, t in zip(visibles, targets))

    # Bare URLs in the text body (so every URL gets the destination checks).
    known = {url for pair in links for url in pair}
    for url in re.findall(r"https?://[^\s<>\"')\]]+", plain_text, re.I):
        url = url.rstrip(".,;:")
        if url not in known:
            links.append((url, url))
            known.add(url)

    unique, seen = [], set()
    for pair in links:
        if pair not in seen:
            seen.add(pair)
            unique.append(pair)
    return unique, forms


def parse_received(value):
    """Return (host, ip) from one Received header's 'from ...' clause."""
    value = " ".join(str(value).split())
    match = re.match(r"from\s+(\S+)", value, re.I)
    host = match.group(1).strip("[]()").lower() if match else ""
    ip = ""
    paren = re.search(r"\(([^)]*)\)", value)
    if paren:
        for token in re.findall(r"[0-9A-Fa-f:.]{3,45}", paren.group(1)):
            try:
                ip = str(ipaddress.ip_address(token.strip(".:")))
                break
            except ValueError:
                continue
    return host, ip


def parse_authentication(message):
    """Return (summary, details, note). Only a header written by OUR server is believed."""
    summary, details, note = {}, {}, ""
    headers = [str(h) for h in message.get_all("Authentication-Results", [])]
    chosen = None
    for header in headers:
        server_id = (header.split(";", 1)[0].split() or [""])[0].lower()
        if not RECEIVING_SERVER_IDS or server_id in RECEIVING_SERVER_IDS:
            chosen = header.lower()
            break
    if headers and chosen is None:
        first = (headers[0].split(";", 1)[0].split() or ["?"])[0][:60]
        note = ("Authentication-Results is present but was not written by our mail server "
                "(authserv-id '" + first + "'), so it was ignored: senders can forge this header.")
    if chosen:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(
                r"\b" + mech + r"=(pass|fail|neutral|none|softfail|temperror|permerror|policy)\b", chosen)
            if m:
                summary[mech] = m.group(1)
        for key in ("smtp.mailfrom", "header.d", "header.from"):
            m = re.search(re.escape(key) + r"=([^\s;]+)", chosen)
            if m:
                details[key] = get_domain(m.group(1)) or m.group(1).strip("<>").lower()
    return summary, details, note


def assess_filename(filename):
    """Return [(severity, reason)] for an attachment filename."""
    name = filename.lower().strip()
    reasons = []
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if DOUBLE_EXTENSION.search(name):
        reasons.append(("high", "double extension disguises an executable or script"))
    elif ext in MACRO_EXTENSIONS:
        reasons.append(("high", "macro-enabled Office file; do not enable macros"))
    elif ext in EXECUTABLE_EXTENSIONS:
        reasons.append(("high", "executable or script file type"))
    elif ext in ARCHIVE_EXTENSIONS:
        reasons.append(("medium", "archive file that can hide its contents from scanners"))
    elif ext in WEB_EXTENSIONS:
        reasons.append(("medium" if ext == ".svg" else "high",
                        "HTML/SVG attachment (can carry a fake login page)"))
    if re.search(r"bank|account[-_ ]?details|remittance|payment[-_ ]?(?:advice|details)", name):
        reasons.append(("low", "file name suggests bank or payment details"))
    return reasons


# --------------------------------------------------
# ANALYSIS
# --------------------------------------------------

class Report:
    def __init__(self, source):
        self.source = source
        self.findings = []

    def add(self, severity, code, message):
        self.findings.append({"severity": severity, "code": code, "message": message})

    def has(self, code):
        return any(f["code"] == code for f in self.findings)


BRANDS_FILE = Path(__file__).resolve().with_name("brands.json")

# Words that may follow a brand name in a display name without making it a different thing:
# "PayPal Security", "DHL Paket", "Bradesco Prime". Anything else after the brand ("Apple Daily",
# "Binance Airdrop Whitelist User") is a weaker claim.
BRAND_GENERIC_WORDS = frozenset("""support security team service services alert alerts notification
notifications billing account accounts verification verify update updates paket pacote pedido prime pay
pago payments payment customer customers care help helpdesk online official mail noreply no reply centre
center de da do live wallet brasil brazil br usa inc ltd group""".split())

_BRAND_TABLE = None   # [(words tuple, brand name, [official domains])], longest names first


def _brand_words(text):
    # Drop symbols and emoji first: normalising would turn the trademark sign into the letters "TM"
    # and glue it to the name ("McAfee\u2122" would read "mcafeetm").
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] not in "SC")
    return re.findall(r"[^\W_]+", normalise_text(text).lower())


def load_brands(path=None):
    """Load brands.json. Validates everything first, so a bad file changes nothing."""
    global _BRAND_TABLE
    path = Path(path) if path else BRANDS_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError("%s is not valid JSON (%s)." % (path, exc))
    if not isinstance(data, dict):
        raise ValueError("%s must contain a JSON object { ... }" % path)
    table = []
    for name, domains in data.items():
        if name.startswith("_"):
            continue
        words = tuple(_brand_words(name))
        if not words:
            raise ValueError("%s: brand name '%s' has no letters or digits" % (path, name))
        if not isinstance(domains, list) or not domains:
            raise ValueError("%s: brand '%s' needs a non-empty list of domains" % (path, name))
        cleaned = [_clean_domain(d, "brand '%s'" % name) for d in domains]
        public = [d for d in cleaned if d in FREEMAIL_DOMAINS]
        if public:
            raise ValueError("%s: %s is a public mailbox domain; listing it as official for '%s' "
                             "would trust every stranger who registers an address there"
                             % (path, public[0], name))
        table.append((words, name, cleaned))
    table.sort(key=lambda row: -len(row[0]))
    _BRAND_TABLE = table
    return len(table)


def brand_claim(display_name, sender_domain):
    """(brand, official domains, strong) if the display name begins with a well-known brand
    while the sender domain is not one of that brand's own domains; otherwise None."""
    global _BRAND_TABLE
    if _BRAND_TABLE is None:
        try:
            load_brands()
        except FileNotFoundError:
            _BRAND_TABLE = []          # no brands.json shipped: the rule stays off (configure() warns)
        # an invalid brands.json raises ValueError on purpose, so a mistake is never silent
    words = _brand_words(display_name)
    if not words:
        return None
    for key, name, domains in _BRAND_TABLE:
        if tuple(words[:len(key)]) == key:
            if sender_domain and in_domains(sender_domain, domains):
                return None
            strong = all(w in BRAND_GENERIC_WORDS for w in words[len(key):])
            return name, domains, strong
    return None


def is_list_mail(message):
    """True for mail sent through mailing-list software."""
    if any(message.get(h) for h in LIST_HEADERS):
        return True
    return str(message.get("Precedence", "")).strip().lower() == "list"


def score_findings(findings):
    """Turn a list of findings into (score, verdict, critical codes)."""
    points = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f["severity"] in points:
            points[f["severity"]] += SEVERITY_POINTS[f["severity"]]
    score = min(100, points["high"] + points["medium"] + min(points["low"], LOW_POINTS_CAP))
    # A link that DISPLAYS one of your own domains but leads elsewhere is critical on its own.
    critical = sorted({f["code"] for f in findings
                       if f["code"] in CRITICAL_CODES
                       or (f["code"] == "LINK_MISMATCH" and f["severity"] == "high")})
    if critical:
        score = max(score, 60)  # keep the number consistent with the HIGH RISK verdict
    verdict = ("HIGH RISK" if score >= 60 or critical else "MEDIUM RISK" if score >= 30
               else "LOW RISK" if score > 0 else "NO INDICATORS")
    return score, verdict, critical


def analyse(path):
    """Analyse an .eml file on disk."""
    with open(path, "rb") as handle:
        return analyse_bytes(handle.read(), str(path))


def analyse_bytes(raw, source="(memory)"):
    """Analyse raw RFC 822 message bytes (used for files and for mailbox scanning)."""
    message = BytesParser(policy=policy.default).parsebytes(raw)

    r = Report(source)
    from_name_raw, from_address = parseaddr(str(message.get("From", "")))
    from_name = normalise_text(from_name_raw)
    reply_name, reply_address = parseaddr(str(message.get("Reply-To", "")))
    _, return_path = parseaddr(str(message.get("Return-Path", "")))
    subject_raw = str(message.get("Subject", ""))
    subject = normalise_text(subject_raw)
    sender_domain = get_domain(from_address)
    reply_domain = get_domain(reply_address)
    return_domain = get_domain(return_path)

    vendor_domains = [d.lower() for d in TRUSTED_VENDOR_DOMAINS.values()]
    sender_trusted = is_trusted_domain(sender_domain)
    sender_approved = in_domains(sender_domain, APPROVED_THIRD_PARTY_DOMAINS)
    sender_vendor = in_domains(sender_domain, vendor_domains)
    sender_protected = sender_trusted or sender_approved or sender_vendor

    msgid_match = re.search(r"@([^>\s]+)", str(message.get("Message-ID", "")))
    msgid_domain = msgid_match.group(1).lower() if msgid_match else ""

    plain_text, html_text, attachments = extract_message_parts(message)
    raw_body = plain_text + "\n" + (html_to_text(html_text) if html_text else "")
    body = normalise_text(raw_body)
    text = subject + "\n" + body
    links, forms = extract_links(plain_text, html_text)

    auth_summary, auth_details, auth_note = parse_authentication(message)
    spf, dkim, dmarc = (auth_summary.get(k) for k in ("spf", "dkim", "dmarc"))

    def aligned(domain):
        return (not domain) or registrable(domain) == registrable(sender_domain)

    spf_ok = spf == "pass" and aligned(auth_details.get("smtp.mailfrom"))
    dkim_ok = dkim == "pass" and aligned(auth_details.get("header.d"))
    auth_validated = dmarc == "pass" or (dmarc is None and (spf_ok or dkim_ok))

    received = message.get_all("Received", [])
    origin_host, origin_ip = parse_received(received[-1]) if received else ("", "")

    safe_link_domains = (TRUSTED_ORG_DOMAINS + APPROVED_THIRD_PARTY_DOMAINS
                         + TRUSTED_LINK_DOMAINS + vendor_domains)
    external_hosts = sorted({h for h in (get_url_host(t) for _, t in links)
                             if h and not in_domains(h, safe_link_domains)})

    # ---- 0. Basic sanity ----------------------------------------------------
    if not from_address:
        shown = " (display name: '%s')" % from_name_raw if from_name_raw else ""
        r.add("high", "MISSING_FROM",
              "The From header has no usable sender address" + shown + ". Genuine mail always "
              "carries one, so a name with an empty address such as From: \"Facebook\" <> is a "
              "forgery sign.")
    if sender_domain and sender_domain.isascii() and not sender_protected \
            and not re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z0-9-]{2,}", sender_domain):
        r.add("high", "SENDER_DOMAIN_INVALID",
              "Sender domain '" + sender_domain + "' is not a fully qualified domain name (it has no "
              "dot, like example.com). Real internet mail always comes from a full domain, so this "
              "is a forgery sign.")
    if sender_domain.endswith(".onmicrosoft.com") and not sender_protected:
        r.add("medium", "SENDER_ONMICROSOFT",
              "Sender uses a default Microsoft 365 tenant address (" + sender_domain + "). "
              "Established organisations send from their own domain; these free default addresses "
              "are commonly used for spam and phishing.")
    if sender_domain and (not sender_domain.isascii() or "xn--" in sender_domain):
        r.add("medium", "SENDER_IDN",
              "Sender domain uses internationalised characters (" + sender_domain
              + "), a common look-alike technique.")
    hidden, mixed = obfuscation_counts(subject_raw + "\n" + raw_body + "\n" + from_name_raw)
    if hidden >= 2 or mixed:
        bits = []
        if hidden >= 2:
            bits.append(str(hidden) + " invisible characters inside words")
        if mixed:
            bits.append(str(mixed) + " word(s) mixing Latin and look-alike Cyrillic/Greek letters")
        r.add("medium", "OBFUSCATION",
              "Text-obfuscation detected (" + "; ".join(bits) + "). This is used to slip "
              "past keyword filters. Phrase rules were run on the cleaned-up text.")

    # ---- 1. Spoofing of a GENUINE protected domain ----------------------------
    if auth_note:
        r.add("high" if sender_protected else "medium", "AUTH_HEADER_UNTRUSTED", auth_note)
    if sender_protected and auth_summary and not auth_validated:
        evidence = ["SPF=%s, DKIM=%s, DMARC=%s" % (spf or "n/a", dkim or "n/a", dmarc or "n/a")]
        if origin_host and registrable(origin_host) != registrable(sender_domain):
            where = origin_host + (" (" + origin_ip + ")" if origin_ip else "")
            evidence.append("it was handed over by external host " + where
                            + ", not by " + sender_domain + " infrastructure")
        what = "genuine organisation domain" if sender_trusted else "approved sender domain"
        r.add("high", "TRUSTED_DOMAIN_SPOOF",
              "Possible spoofing of the " + what + " " + sender_domain
              + ": the From address uses it, but authentication did not validate ("
              + "; ".join(evidence) + "). This is the real domain being forged, "
              "not a look-alike domain.")
    elif sender_protected and not auth_summary and origin_host \
            and registrable(origin_host) != registrable(sender_domain):
        where = origin_host + (" (" + origin_ip + ")" if origin_ip else "")
        what = "genuine organisation domain" if sender_trusted else "approved sender domain"
        r.add("high", "TRUSTED_DOMAIN_SPOOF",
              "Possible spoofing of the " + what + " " + sender_domain + ": no trustworthy "
              "authentication result exists to prove the sender, and the message was handed "
              "over by external host " + where + ", not by " + sender_domain
              + " infrastructure.")
    elif sender_protected and not auth_summary and not auth_note:
        r.add("info", "NO_AUTH_RESULTS",
              "Sender uses a protected domain but there are no Authentication-Results "
              "headers, so the sender cannot be verified from this file.")
    elif not auth_summary and not auth_note:
        r.add("info", "NO_AUTH_RESULTS",
              "No SPF/DKIM/DMARC results found in Authentication-Results.")

    # ---- 2. Look-alike domains and display-name claims ------------------------
    claimed = [n for n in list(ORG_NAMES) + list(TRUSTED_VENDOR_DOMAINS)
               if re.search(r"\b" + re.escape(n) + r"\b", from_name, re.I)
               or normalise_label(n) in normalise_label(from_name)]
    lookalike = find_lookalike(sender_domain)
    if lookalike:
        name, genuine, reason = lookalike
        msg = ("Sender domain " + sender_domain + " imitates '" + name + "' (genuine domain: "
               + genuine + "): " + reason + ".")
        if claimed:
            msg += " The display name also claims '" + claimed[0] + "'."
        if auth_summary and auth_validated:
            msg += (" SPF/DKIM/DMARC passing here only proves the mail came from "
                    + sender_domain + " itself, not from " + genuine + ".")
        r.add("high", "LOOKALIKE_SENDER_DOMAIN", msg)

    if sender_domain and not sender_protected and not lookalike:
        for name in ORG_NAMES:
            if re.search(r"\b" + re.escape(name) + r"\b", from_name, re.I):
                r.add("high", "DISPLAY_NAME_ORG",
                      "Display name uses the organisation name '" + name + "' but the sender "
                      "domain " + sender_domain + " is not an approved organisation domain.")
                break
        for vendor, vendor_domain in TRUSTED_VENDOR_DOMAINS.items():
            if re.search(r"\b" + re.escape(vendor) + r"\b", from_name, re.I):
                r.add("high", "VENDOR_DOMAIN_MISMATCH",
                      "Display name references " + vendor + " but the sender domain is "
                      + sender_domain + " (configured trusted domain: " + vendor_domain
                      + "). Verify independently before acting.")
                break

    if not sender_protected:
        claim = brand_claim(from_name_raw, sender_domain)   # raw: the matcher cleans symbols itself
        if claim:
            brand, official, strong = claim
            r.add("high" if strong else "medium", "BRAND_IMPERSONATION",
                  "Display name claims to be '" + brand + "' but the sender domain ("
                  + (sender_domain or "none") + ") is not one of its domains (for example "
                  + ", ".join(official[:3]) + ")."
                  + ("" if strong else " The name continues with other words, so this is a weaker claim."))

    # ---- 3. Reply-To, Return-Path, Message-ID ---------------------------------
    list_mail = is_list_mail(message)
    if reply_address and reply_address.lower() != from_address.lower():
        same_name = bool(from_name and reply_name
                         and normalise_text(from_name_raw).lower() == normalise_text(reply_name).lower())
        detail = "Reply-To (" + reply_address + ") differs from From (" + from_address + ")"
        if same_name:
            detail += " and reuses the same display name"
        if sender_trusted and not is_trusted_domain(reply_domain):
            r.add("high", "REPLY_TO_DIVERSION",
                  detail + ". Replies would leave the organisation domain and go to "
                  + reply_domain + ".")
        elif list_mail:
            pass  # mailing-list software sets Reply-To to the list; explained once below
        elif registrable(reply_domain) != registrable(sender_domain):
            r.add("medium", "REPLY_TO_MISMATCH", detail + ".")
        else:
            r.add("low", "REPLY_TO_MISMATCH", detail + " (same domain).")

    if list_mail:
        r.add("info", "LIST_MAIL",
              "Mailing-list headers found, so differences in Reply-To, Return-Path and "
              "Message-ID are normal and were not scored.")
    else:
        if return_domain and sender_domain and registrable(return_domain) != registrable(sender_domain):
            r.add("low", "RETURN_PATH_MISMATCH",
                  "Return-Path domain " + return_domain + " differs from From domain "
                  + sender_domain + ".")
        if msgid_domain and sender_domain and registrable(msgid_domain) != registrable(sender_domain):
            r.add("low", "MESSAGE_ID_MISMATCH",
                  "Message-ID was generated by " + msgid_domain + ", not by the From domain "
                  + sender_domain + ".")
    if sender_domain in FREEMAIL_DOMAINS and re.search(
            r"\b(?:orders?|support|accounts?|billing|security|helpdesk|service|team|admin|"
            r"payments?|online|ltd|limited|mart|store|shop)\b", from_name, re.I):
        r.add("medium", "FREEMAIL_BUSINESS_NAME",
              "Business-style display name '" + from_name + "' is sent from the free webmail "
              "domain " + sender_domain + ".")

    # ---- 4. Authentication results (generic) ------------------------------------
    if auth_summary and not r.has("TRUSTED_DOMAIN_SPOOF"):
        bad = {k.upper(): v for k, v in auth_summary.items() if v != "pass"}
        if bad:
            sev = "high" if "fail" in bad.values() else "medium"
            r.add(sev, "AUTH_NOT_PASSED", "Authentication did not fully pass: "
                  + ", ".join(k + "=" + v for k, v in bad.items()) + ".")
    dkim_domain = auth_details.get("header.d")
    if dkim == "pass" and dkim_domain and sender_domain \
            and registrable(dkim_domain) != registrable(sender_domain):
        r.add("low", "DKIM_NOT_ALIGNED",
              "DKIM passed for " + dkim_domain + ", which is not the From domain "
              + sender_domain + ".")

    # ---- 5. Subject / thread / mailer consistency ------------------------------
    if re.match(r"\s*re\s*:", subject, re.I) \
            and not message.get("In-Reply-To") and not message.get("References") \
            and not message.get("Thread-Index"):   # Outlook/Exchange thread this way instead
        r.add("medium", "FAKE_THREAD",
              "Subject starts with RE: but the message has no In-Reply-To, References or "
              "Thread-Index header, so it is not part of a real conversation thread.")
    mailer = str(message.get("X-Mailer", "")).strip()
    if mailer and re.search(r"sent from my (?:iphone|ipad)", body, re.I) \
            and not re.search(r"iphone|ipad|apple", mailer, re.I):
        r.add("medium", "MAILER_MISMATCH",
              "Body claims 'Sent from my iPhone' but the X-Mailer header says '" + mailer
              + "', which is a scripted sending tool, not an iPhone.")

    # ---- 6. Language indicators ----------------------------------------------
    urgent = bool(URGENCY.search(text)) or any(p.search(text) for p in URGENCY_DEADLINES) \
        or bool(re.search(r"\bconfidential\b", subject, re.I))
    secrecy = bool(SECRECY.search(text))
    financial = bool(FINANCIAL.search(text))
    has_amount = bool(AMOUNT.search(text))
    lure = bool(CREDENTIAL_LURE.search(text))

    if urgent:
        phrases = matched_phrases([URGENCY] + URGENCY_DEADLINES, text)
        if re.search(r"\bconfidential\b", subject, re.I):
            phrases.append("confidential (in subject)")
        r.add("low", "URGENCY", "Urgency or deadline-pressure language detected: "
              + quoted(phrases) + ".")
    if secrecy:
        r.add("medium", "SECRECY",
              "Secrecy or isolation language detected (asks the reader not to share or verify): "
              + quoted(matched_phrases(SECRECY, text)) + ".")
    if financial:
        r.add("low", "FINANCIAL", "Financial transaction, refund or fee language detected: "
              + quoted(matched_phrases(FINANCIAL, text)) + ".")
    if financial and secrecy and has_amount:
        r.add("high", "BEC_PATTERN",
              "Pattern consistent with business email compromise (CEO fraud): a payment request "
              "with a specific amount, secrecy, and no way to verify by phone.")

    hits = [label for label, rx in PAYMENT_CHANGE_GROUPS if rx.search(text)]
    if hits:
        r.add("high" if financial else "medium", "PAYMENT_REDIRECTION",
              "Payment-detail change or redirection indicators: " + "; ".join(hits)
              + ". Confirm through a previously known contact channel before paying, even if "
              "the sender domain looks genuine.")

    if ACCOUNT_THREAT.search(text):
        r.add("medium", "ACCOUNT_THREAT",
              "Account-threat language detected: suspension, lockout or access revocation: "
              + quoted(matched_phrases(ACCOUNT_THREAT, text)) + ".")
    if lure:
        # Only senders YOU approved in the config (your own domain, suppliers, approved third
        # parties) get the lower score. A domain the detector knows nothing about can pass
        # SPF/DKIM too, so authentication alone must never lower the score.
        quiet = sender_protected and auth_validated and not external_hosts
        r.add("low" if quiet else "medium", "CREDENTIAL_LURE",
              "Account-security wording detected: " + quoted(matched_phrases(CREDENTIAL_LURE, text))
              + (" (validated sender from an approved domain, links stay on approved domains: "
                 "probably a routine notice)."
                 if quiet else " (asks the reader to verify, secure or sign in)."))
    if MACRO_INSTRUCTIONS.search(text):
        r.add("high", "MACRO_INSTRUCTION",
              "Instruction to enable macros or active document content detected: "
              + quoted(matched_phrases(MACRO_INSTRUCTIONS, text)) + ".")
    if LEGAL_PRESSURE.search(text):
        r.add("medium", "LEGAL_PRESSURE", "Legal or reputational pressure language detected: "
              + quoted(matched_phrases(LEGAL_PRESSURE, text)) + ".")
    if PARCEL_FEE.search(text):
        r.add("medium", "PARCEL_FEE",
              "Parcel-delivery fee or customs-charge language detected: "
              + quoted(matched_phrases(PARCEL_FEE, text)) + ". Check the shipment with the "
              "carrier's official website.")
    if PARCEL_THREAT.search(text):
        r.add("medium", "PARCEL_THREAT", "Parcel or delivery consequence/threat language detected: "
              + quoted(matched_phrases(PARCEL_THREAT, text)) + ".")
    if GENERIC_GREETING.search(text):
        r.add("low", "GENERIC_GREETING", "Generic greeting used instead of the recipient's name: "
              + quoted(matched_phrases(GENERIC_GREETING, text)) + ".")

    # ---- 7. Links -----------------------------------------------------------------
    # A link to a login or reset page is routine in legitimate mail (newsletters, receipts,
    # account notices). It only means something when the email also demands account action.
    cred_severity = "medium" if (lure or ACCOUNT_THREAT.search(text)) else "low"
    found = {}  # code -> (severity, [examples])

    def note(code, severity, example):
        sev, examples = found.get(code, (severity, []))
        if SEVERITY_ORDER[severity] < SEVERITY_ORDER[sev]:
            sev = severity
        if example not in examples:
            examples.append(example)
        found[code] = (sev, examples)

    for visible, target in links:
        target_host = get_url_host(target)
        if not target_host:
            continue
        shown_host = visible_text_host(visible)
        if shown_host and registrable(shown_host) != registrable(target_host):
            severity = "high" if in_domains(shown_host, TRUSTED_ORG_DOMAINS
                                            + APPROVED_THIRD_PARTY_DOMAINS) else "medium"
            note("LINK_MISMATCH", severity, shown_host + " -> " + target_host)
        parsed = urlsplit(target)
        path = parsed.path or ""
        own_host = in_domains(target_host, safe_link_domains)
        if CREDENTIAL_PATH.search(path) and not own_host:
            note("LINK_CREDENTIAL_PATH", cred_severity, target_host + path)
        if PAYMENT_PATH.search(path) and not own_host:
            note("LINK_PAYMENT_PATH", "medium", target_host + path)
        if is_ip_host(target_host):
            note("LINK_IP_HOST", "medium", target_host)
        if target_host in URL_SHORTENERS:
            note("LINK_SHORTENER", "low", target_host)
        if "xn--" in target_host:
            note("LINK_PUNYCODE", "medium", target_host)
        if target_host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            note("LINK_SUSPICIOUS_TLD", "low", target_host)
        if parsed.username:
            note("LINK_USERINFO", "medium", target_host)
        if parsed.scheme.lower() == "http":
            note("LINK_NOT_HTTPS", "low", target_host)
        look = find_lookalike(target_host)
        if look and registrable(target_host) != registrable(sender_domain or ""):
            note("LINK_LOOKALIKE", "high", target_host + " imitates " + look[1])

    labels = {
        "LINK_MISMATCH": "Displayed link hostname differs from the real destination: ",
        "LINK_CREDENTIAL_PATH": "Possible credential-harvesting link (login/verify/reset path): ",
        "LINK_PAYMENT_PATH": "Possible payment-card collection link: ",
        "LINK_IP_HOST": "Link points to a raw IP address: ",
        "LINK_SHORTENER": "Link uses a URL shortener that hides the destination: ",
        "LINK_PUNYCODE": "Link host uses punycode (possible look-alike characters): ",
        "LINK_SUSPICIOUS_TLD": "Link uses a top-level domain often abused for phishing: ",
        "LINK_USERINFO": "Link embeds a user@ section that can disguise the real host: ",
        "LINK_NOT_HTTPS": "Link does not use HTTPS: ",
        "LINK_LOOKALIKE": "Link host imitates a protected name: ",
    }
    for code, (severity, examples) in found.items():
        r.add(severity, code, labels[code] + "; ".join(examples[:3]))
    shown = [f for f in forms if f["action"]]
    if shown:
        targets = "; ".join(f["action"] for f in shown)[:200]
        if any(f["sensitive"] for f in shown):
            r.add("medium", "HTML_FORM", "Email body contains an HTML form that asks for a password, "
                  "card number or similar sensitive field and submits it to: " + targets)
        else:
            r.add("low", "HTML_FORM", "Email body contains an HTML form (no password or card field) "
                  "that submits data to: " + targets)

    if sender_trusted and external_hosts:
        risky = lure or "LINK_CREDENTIAL_PATH" in found or "LINK_PAYMENT_PATH" in found
        r.add("high" if risky else "medium", "INTERNAL_SENDER_EXTERNAL_LINK",
              "Mail from the organisation's own domain links to outside site(s): "
              + ", ".join(external_hosts[:3]) + "."
              + (" Combined with account-verification wording this is the typical pattern of "
                 "a compromised internal mailbox, even though the sender domain is genuine."
                 if risky else " Check that the destination is expected."))

    # ---- 8. Attachments -------------------------------------------------------------
    for attachment in attachments:
        for severity, reason in assess_filename(attachment["filename"]):
            r.add(severity, "ATTACHMENT", "Attachment " + attachment["filename"] + ": " + reason + ".")

    # Text-format samples name the attachment in the body instead of carrying a MIME part.
    # Count those as attachments too, so the report never says "0" for an email that has one.
    claimed_match = re.search(r"(?im)^\s*Attachment:\s*(.+?)(?:\s+\(|$)", plain_text)
    if claimed_match and not attachments:
        claimed_name = claimed_match.group(1).strip()
        attachments.append({
            "filename": claimed_name,
            "content_type": "unknown",
            "disposition": "named in message text (no MIME part in this file)",
            "size": 0,
        })
        for severity, reason in assess_filename(claimed_name):
            r.add(severity, "ATTACHMENT", "Attachment " + claimed_name + ": " + reason + ".")

    if attachments:
        r.add("low", "ATTACHMENT_PRESENT",
              "Email carries " + str(len(attachments)) + " attachment(s): "
              + ", ".join(a["filename"] for a in attachments[:5])
              + ". Attachments are a common malware route; do not open them until the "
              "sender is verified through a known channel.")
        risky_types = any(sev in ("high", "medium")
                          for a in attachments for sev, _ in assess_filename(a["filename"]))
        if risky_types and len(re.sub(r"\s+", "", body)) < 200:
            r.add("medium", "RISKY_ATTACHMENT_NO_TEXT",
                  "A risky attachment type arrives with almost no explanatory text.")
        if re.search(r"\b(?:please\s+)?(?:open|view|download)\b.{0,40}"
                     r"\b(?:attached|document|file|claim)\b", text, re.I | re.S):
            r.add("medium", "ATTACHMENT_OPEN_PROMPT",
                  "Message pressures the reader to open the attachment.")
    elif re.search(r"\b(?:attached|attachment|enclosed)\b", text, re.I):
        r.add("low", "ATTACHMENT_MENTIONED",
              "Message refers to an attachment but none was found in this file.")

    # ---- Scoring ------------------------------------------------------------------------
    r.findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])  # stable sort
    score, verdict, critical = score_findings(r.findings)
    c_score, c_verdict, c_critical = score_findings(
        [f for f in r.findings if f["code"] not in AUTH_CODES])
    headline = next((f["message"] for f in r.findings if f["severity"] == "high"), None)

    return {
        "file": r.source,
        "config": CONFIG_SOURCE,
        "from_name": from_name_raw, "from_address": from_address, "sender_domain": sender_domain,
        "sender_is_genuine_org_domain": sender_trusted,
        "sender_is_approved_third_party": sender_approved,
        "reply_to": reply_address, "subject": subject_raw,
        "attachments": attachments, "links": links,
        "authentication": auth_summary,
        "origin": {"host": origin_host, "ip": origin_ip},
        "x_mailer": mailer, "precedence": str(message.get("Precedence", "")).strip(),
        "score": score, "verdict": verdict, "critical": critical, "primary_finding": headline,
        # the same message scored WITHOUT the SPF/DKIM/DMARC-based rules (used by evaluate.py)
        "content_only": {"score": c_score, "verdict": c_verdict, "critical": c_critical},
        "findings": r.findings,
    }


# --------------------------------------------------
# REPORT
# --------------------------------------------------

def print_report(res):
    print("\n========== EMAIL PHISHING ANALYSIS ==========")
    print("File:", res["file"])
    print("Config:", res["config"])
    print("From name:", show(res["from_name"]) or "Not supplied")
    print("From address:", res["from_address"] or "Not supplied")
    tag = ("(genuine organisation domain)" if res["sender_is_genuine_org_domain"]
           else "(approved third-party domain)" if res["sender_is_approved_third_party"] else "")
    print("Sender domain:", res["sender_domain"] or "Not available", tag)
    print("Reply-To:", res["reply_to"] or "Not supplied")
    print("Subject:", show(res["subject"]) or "Not supplied")
    origin = res["origin"]
    if origin["host"]:
        print("First hop:", origin["host"], ("(" + origin["ip"] + ")") if origin["ip"] else "")

    print("\nAUTHENTICATION:",
          ", ".join(k.upper() + "=" + v for k, v in res["authentication"].items())
          or "no trusted results found")
    if res["x_mailer"] or res["precedence"]:
        print("MAILER CONTEXT:", res["x_mailer"], res["precedence"],
              "(contextual only; legitimate senders use bulk tools too)")

    print("\nATTACHMENTS FOUND:", len(res["attachments"]))
    for a in res["attachments"]:
        print("  -", a["filename"], "|", a["disposition"], "|", a["content_type"], "|",
              a["size"], "bytes")
    print("\nLINKS EXTRACTED:", len(res["links"]))
    for visible, target in res["links"]:
        print("  - shown:", visible, "\n    real: ", target)

    print("\nRISK:", res["verdict"], "(score %d/100)" % res["score"])
    if res["critical"]:
        print("CRITICAL INDICATORS:", ", ".join(res["critical"]))
    if res["primary_finding"]:
        print("PRIMARY FINDING:", res["primary_finding"])

    print("\nINDICATORS:")
    if res["findings"]:
        for i, f in enumerate(res["findings"], 1):
            print("[%d] [%s] %s" % (i, f["severity"].upper(), f["message"]))
    else:
        print("No configured indicators detected.")

    print("\nLIMITATIONS: indicators are not proof; Authentication-Results must come from a")
    print("trusted receiving server; nothing is opened, executed or visited; allowlists")
    print("must be maintained; legitimate third parties may send from other domains.")
    print("\n========== END OF ANALYSIS ==========")


def collect_files(paths):
    files = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            found = sorted(path.glob("*.eml"))
            if not found:
                print("WARNING: no .eml files in folder:", path, file=sys.stderr)
            files.extend(found)
        else:
            files.append(path)
    return files


def main():
    # Windows consoles often cannot print every character; never crash on output.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="Rule-based email phishing indicator analyser.")
    parser.add_argument("paths", nargs="*", default=["sample_email.eml"],
                        help=".eml files or folders containing .eml files")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a text report")
    parser.add_argument("--config", metavar="FILE",
                        help="JSON file with your organisation settings (default: config.json)")
    args = parser.parse_args()

    try:
        message = configure(args.config)
    except (OSError, ValueError) as exc:
        print("CONFIG ERROR:", exc, file=sys.stderr)
        sys.exit(2)
    if message.startswith("WARNING"):
        print(message, file=sys.stderr)

    results, failed = [], False
    for path in collect_files(args.paths):
        try:
            results.append(analyse(path))
        except FileNotFoundError:
            print("ERROR: Could not find email file:", path, file=sys.stderr)
            failed = True
        except Exception as exc:  # one bad file must not stop a batch run
            print("ERROR: Could not analyse %s (%s: %s)" % (path, type(exc).__name__, exc),
                  file=sys.stderr)
            failed = True
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        for res in results:
            print_report(res)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
