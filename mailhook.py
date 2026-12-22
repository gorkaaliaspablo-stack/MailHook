
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import webbrowser
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from email import message_from_bytes, policy
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterable, Optional
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

VERSION = "1.3"
MAX_INPUT_BYTES = 50 * 1024 * 1024



THRESHOLD_MEDIUM = 30
THRESHOLD_HIGH = 60

CATEGORY_CAPS = {
    "Autenticación": 35,
    "Remitente": 30,
    "Enlaces": 45,
    "Adjuntos": 55,
    "Contenido": 15,
    "Reputación": 50,
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "t.ly",
    "tiny.cc", "bl.ink", "s.id", "acortar.link", "lnkd.in", "qrco.de",
}

# Plataformas donde cualquiera publica gratis: cada subdominio es un "dueño".
FREE_HOSTING = {
    "github.io", "gitlab.io", "web.app", "firebaseapp.com", "pages.dev",
    "workers.dev", "netlify.app", "vercel.app", "herokuapp.com",
    "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "glitch.me",
    "r2.dev", "azurewebsites.net", "onrender.com",
}

# Sufijos públicos de dos niveles más habituales (NO es la lista completa).
TWO_LEVEL_SUFFIXES = {
    "com.es", "org.es", "nom.es", "gob.es", "edu.es", "co.uk", "org.uk",
    "ac.uk", "gov.uk", "com.mx", "gob.mx", "org.mx", "com.ar", "gob.ar",
    "com.co", "gov.co", "com.pe", "gob.pe", "com.ve", "com.ec", "com.uy",
    "com.br", "gov.br", "com.pt", "com.au", "net.au", "co.nz", "co.jp",
    "co.kr", "co.in", "co.za", "com.cn", "com.tr", "com.sg", "com.hk",
    "com.tw", "com.pl", "co.il", "eu.com", "uk.com",
}

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "outlook.es", "hotmail.com",
    "hotmail.es", "live.com", "yahoo.com", "yahoo.es", "icloud.com",
    "proton.me", "protonmail.com", "gmx.com", "gmx.es", "aol.com",
    "mail.com", "yandex.com", "zoho.com", "tutanota.com",
}

# Pasarelas que reescriben enlaces: dominio -> parámetro con la URL original.
URL_WRAPPERS = {
    "safelinks.protection.outlook.com": "url",
    "www.google.com": "q",
    "l.facebook.com": "u",
}

EXT_EXECUTABLE = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msix", "appx", "bat", "cmd",
    "ps1", "psm1", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "jar",
    "lnk", "reg", "dll", "chm", "url", "scf", "application", "apk", "sh",
}
EXT_CONTAINER = {"iso", "img", "vhd", "vhdx", "ace", "cab", "one", "xll"}
EXT_HTML = {"html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"}
EXT_MACRO = {"docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "ppam"}
EXT_ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "tgz", "bz2", "xz"}
EXT_DECOY = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip",
}

# Se buscan sobre texto en minúsculas y sin tildes. Puntúa la COMBINACIÓN de
# grupos, no cada palabra: un solo grupo es informativo y suma 0.
KEYWORD_GROUPS = {
    "urgencia": [
        r"\burgente(?:mente)?\b", r"\bde inmediato\b", r"\binmediatamente\b",
        r"\bultimo aviso\b", r"\b(?:en|dentro de) (?:las proximas )?\d{1,3} ?(?:h|horas)\b",
        r"\burgent(?:ly)?\b", r"\bimmediate(?:ly)?\b", r"\bfinal notice\b",
        r"\bwithin (?:the next )?\d{1,3} hours\b", r"\bact now\b",
    ],
    "credenciales": [
        r"\b(?:verifi(?:que|ca|car)|confirm(?:e|a|ar)|actuali(?:ce|za|zar)|valid(?:e|a|ar)|introdu(?:zca|ce|cir))"
        r" (?:su|sus|tu|tus) (?:cuenta|identidad|datos|contrasena|clave|informacion|acceso)\b",
        r"\b(?:verify|confirm|update|validate) your (?:account|identity|password|information|details|login)\b",
        r"\b(?:contrasena|password) (?:ha caducado|caduca|expira|expires|has expired|will expire)\b",
    ],
    "amenaza": [
        r"\b(?:cuenta|tarjeta|acceso|servicio)(?: \w+){0,3} (?:suspendid|bloquead|cancelad|restringid|desactivad|limitad)[oa]\b",
        r"\b(?:actividad|acceso) (?:inusual|sospechos[oa]|no autorizad[oa])\b",
        r"\baccount(?: \w+){0,3} (?:suspended|locked|disabled|restricted|terminated|limited)\b",
        r"\b(?:unusual|suspicious|unauthorized) (?:activity|sign-?in|login|access)\b",
    ],
    "pago": [
        r"\bfactura (?:pendiente|impagada|vencida)\b", r"\bpago (?:pendiente|rechazado|fallido)\b",
        r"\btransferencia (?:urgente|inmediata|pendiente)\b", r"\breembolso\b",
        r"\btasas? de (?:aduana|envio)\b", r"\btarjetas? regalo\b",
        r"\b(?:overdue|unpaid) invoice\b", r"\bgift cards?\b", r"\bwire transfer\b",
    ],
    "saludo genérico": [
        r"\bestimad[oa] (?:cliente|usuari[oa])\b", r"\bdear (?:customer|user|client)\b",
    ],
}

# --------------------------------------------------------------------------
# Modelos de datos
# --------------------------------------------------------------------------


@dataclass
class AuthResult:
    """Resultado de SPF, DKIM o DMARC tal como lo declaró el servidor."""
    status: str = "ausente"
    domain: str = ""


@dataclass
class UrlInfo:
    normalized: str
    scheme: str
    host: str = ""
    domain: str = ""
    subdomain: str = ""
    port: Optional[int] = None
    params: list[tuple[str, str]] = field(default_factory=list)
    userinfo: bool = False
    malformed: bool = False
    origins: list[str] = field(default_factory=list)
    visible_text: str = ""
    mismatch: str = ""      # dominio que se muestra, si difiere del real
    hidden: bool = False
    wrapper: bool = False   # pasarela que reescribe enlaces

    @property
    def clickable(self) -> bool:
        """Falso para recursos remotos (imágenes), que no se pulsan."""
        return any(o != "imagen" for o in self.origins)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    extension: str
    sha256: str
    inline: bool = False
    is_pe: bool = False
    zip_members: list[str] = field(default_factory=list)
    zip_encrypted: bool = False


@dataclass
class Finding:
    category: str
    title: str
    detail: str
    points: int
    critical: bool = False
    applied: int = 0        # puntos tras aplicar el tope de su categoría


@dataclass
class Report:
    source: str
    headers: dict[str, str]
    has_headers: bool
    from_name: str
    from_addr: str
    reply_to: str
    return_path: str
    auth: dict[str, AuthResult]
    urls: list[UrlInfo]
    attachments: list[Attachment]
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    vt: list[tuple[str, str]] = field(default_factory=list)
    score: int = 0
    level: str = "BAJO"


# --------------------------------------------------------------------------
# Utilidades de texto y dominios
# --------------------------------------------------------------------------


def clean(value: object, limit: int = 0) -> str:
    """Neutraliza caracteres de control y bidi antes de mostrar un valor.

    Evita que un correo hostil inyecte secuencias ANSI en la terminal o
    invierta el nombre de un archivo con U+202E.
    """
    out = []
    for ch in re.sub(r"\s+", " ", str(value)).strip():
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co"):
            out.append(f"[U+{ord(ch):04X}]")
        else:
            out.append(ch)
    text = "".join(out)
    return text[: limit - 1] + "…" if limit and len(text) > limit else text


def fold(text: str) -> str:
    """Minúsculas, sin tildes ni caracteres invisibles, espacios simples."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))
    return re.sub(r"\s+", " ", text).lower()


def decode_bytes(data: bytes, charset: Optional[str]) -> str:
    """Decodifica probando el charset declarado y alternativas comunes."""
    for candidate in (charset, "utf-8", "cp1252"):
        if candidate:
            try:
                return data.decode(candidate)
            except (LookupError, UnicodeError, ValueError):
                continue
    return data.decode("latin-1")


def decode_mime(value: object) -> str:
    """Decodifica una cabecera RFC 2047 sin lanzar excepciones."""
    raw = str(value or "")
    try:
        chunks = decode_header(value if value is not None else "")
    except Exception:  # cabeceras corruptas: mejor el valor crudo que nada
        return raw
    return "".join(
        decode_bytes(c, None if cs == "unknown-8bit" else cs) if isinstance(c, bytes) else c
        for c, cs in chunks
    )


def as_ip(host: str) -> Optional[str]:
    """Devuelve la IP si el host lo es, incluso en decimal, octal o hex."""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for part in parts:
        if not re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", part):
            return None
        try:
            base = 16 if part[:2].lower() == "0x" else 8 if len(part) > 1 and part[0] == "0" else 10
            nums.append(int(part, base))
        except ValueError:
            return None
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return None
    total = nums[-1]
    for i, n in enumerate(nums[:-1]):
        total += n << (8 * (3 - i))
    return str(ipaddress.IPv4Address(total))


def split_domain(host: str) -> tuple[str, str]:
    """Separa un host en (dominio registrable aproximado, subdominio)."""
    host = host.lower().strip(".")
    if not host or as_ip(host):
        return host, ""
    labels = host.split(".")
    last_two = ".".join(labels[-2:])
    size = 3 if last_two in TWO_LEVEL_SUFFIXES or last_two in FREE_HOSTING else 2
    return ".".join(labels[-size:]), ".".join(labels[:-size])


def registrable(host: str) -> str:
    return split_domain(host)[0]


def in_domain_set(host: str, domains: Iterable[str]) -> bool:
    """Verdadero si el host es uno de los dominios o un subdominio suyo."""
    return any(host == d or host.endswith("." + d) for d in domains)


def to_ascii_host(host: str) -> str:
    """Convierte un host Unicode a punycode."""
    if host.isascii():
        return host.lower()
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return host.lower()


def is_punycode(host: str) -> bool:
    return any(label.startswith("xn--") for label in host.split(".")) or not host.isascii()


def unicode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def parse_address(raw: object) -> tuple[str, str]:
    """Devuelve (nombre visible, dirección) tolerando cabeceras rotas."""
    text = re.sub(r"[\r\n]+", " ", str(raw or ""))
    name, addr = parseaddr(text)
    if "@" not in addr:
        decoded = decode_mime(text)
        found = re.findall(r"[^\s<>\"',;:()]+@[^\s<>\"',;:()]+", decoded)
        addr = found[-1] if found else ""
        name = decoded.split("<")[0] if "<" in decoded else ""
    return decode_mime(name).strip(" \"'"), addr.lower()


def addr_domain(addr: str) -> str:
    return to_ascii_host(addr.rpartition("@")[2].strip(" .>")) if "@" in addr else ""


def defang(url: str) -> str:
    """Desactiva una URL o dominio para mostrarlo sin riesgo de clic."""
    head, sep, rest = url.partition("://")
    if not sep:
        return url.replace(".", "[.]")
    host, slash, path = rest.partition("/")
    return head.replace("http", "hxxp") + "://" + host.replace(".", "[.]") + slash + path


# --------------------------------------------------------------------------
# Entrada y parseo del mensaje
# --------------------------------------------------------------------------


def check_input(data: bytes) -> None:
    """Rechaza entradas que no se pueden analizar, con un motivo claro."""
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("la entrada supera el límite de 50 MB")
    if not data.strip():
        raise ValueError("la entrada está vacía")
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        raise ValueError("es un .msg de Outlook, un formato no compatible; guarda el correo como .eml")


def find_file(text: str) -> Optional[str]:
    """Interpreta una línea como ruta (admite comillas y arrastrar y soltar)."""
    name = text.strip().removeprefix("& ").strip().strip("\"'")
    if not name or len(name) > 1000:
        return None
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (name, os.path.join(here, name)):
        try:
            if os.path.isfile(candidate):
                return candidate
        except ValueError:
            pass
    return None


def read_console() -> tuple[bytes, str]:
    """Pide por consola la ruta de un archivo o el correo pegado.

    Se lee línea a línea: la consola de Windows rechaza lecturas de más de
    32 MB, y así basta un solo Ctrl+Z para terminar.
    """
    keys = "Ctrl+Z y Enter" if os.name == "nt" else "Ctrl+D"
    print("Escribe o arrastra aquí la ruta de un archivo .eml y pulsa Enter.\n"
          f"O pega el correo completo y termina con {keys} en una línea nueva:\n", file=sys.stderr)
    lines: list[bytes] = []
    size = 0
    for line in iter(sys.stdin.buffer.readline, b""):
        if not lines:
            text = line.decode("utf-8", "replace").strip()
            path = find_file(text)
            if path:
                return read_input(path)
            if re.fullmatch(r"[^<>@]+\.(?:eml|txt)[\"']?", text, re.I) and not re.match(r"[\w-]+:\s", text):
                raise ValueError(f"no se encuentra el archivo {clean(text, 200)}")
        lines.append(line)
        size += len(line)
        if size > MAX_INPUT_BYTES:
            break
    return b"".join(lines), "texto pegado"


def read_input(path: Optional[str]) -> tuple[bytes, str]:
    """Lee el correo de un archivo, de una tubería o de la consola."""
    if path and path != "-":
        with open(path, "rb") as fh:
            data, source = fh.read(MAX_INPUT_BYTES + 1), os.path.basename(path)
    elif sys.stdin.isatty():
        data, source = read_console()
    else:
        data, source = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1), "texto pegado"
    check_input(data)
    return data, source


def parse_message(data: bytes) -> tuple[Message, bool]:
    """Parsea el correo. El booleano indica si traía cabeceras reales."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # "Unicode" de Windows
        data = data.decode("utf-16", "replace").encode("utf-8")
    data = data.removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n\t ")
    head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0]
    known = rb"(?im)^(from|to|subject|date|received|return-path|message-id|mime-version|content-type|reply-to)[ \t]*:"
    first_line_ok = re.match(rb"[!-9;-~]+[ \t]*:|From ", data)
    has_headers = bool(first_line_ok and re.search(known, head))
    if not has_headers:
        kind = b"html" if re.search(rb"(?i)<(html|body|a|div|table)\b", data) else b"plain"
        data = b"Content-Type: text/" + kind + b"\nContent-Transfer-Encoding: 8bit\n\n" + data
    # compat32 no interpreta las cabeceras al leerlas, así que no falla con
    # valores corruptos (policy.default sí puede lanzar excepciones).
    return message_from_bytes(data, policy=policy.compat32), has_headers


def extract_headers(msg: Message) -> dict[str, str]:
    names = ("From", "Reply-To", "Return-Path", "Subject", "Date",
             "Message-ID", "Authentication-Results")
    return {
        n: " | ".join(re.sub(r"\s+", " ", decode_mime(v)).strip() for v in msg.get_all(n, []))
        for n in names
    }


def strip_comments(value: str) -> str:
    """Quita comentarios (…) anidados: pueden contener falsos 'spf=pass'."""
    out, depth = [], 0
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out)


def parse_auth(msg: Message, trusted_id: Optional[str]) -> tuple[dict[str, AuthResult], list[str]]:
    """Interpreta SPF/DKIM/DMARC.

    Cada servidor añade su cabecera ARRIBA, así que solo se confía en la
    primera (o en --authserv-id). Las demás pudo escribirlas el atacante.
    """
    results = {m: AuthResult() for m in ("spf", "dkim", "dmarc")}
    notes: list[str] = []
    parsed: list[tuple[str, list[str]]] = []
    for value in msg.get_all("Authentication-Results", []):
        segments = [s.strip() for s in strip_comments(str(value)).split(";") if s.strip()]
        if not segments:
            continue
        first = segments[0].split()[0].lower()
        # Exchange Online omite el identificador y empieza por "spf=..."
        parsed.append(("", segments) if "=" in first else (first, segments[1:]))

    if parsed:
        chosen = trusted_id.lower() if trusted_id else parsed[0][0]
        valid = [segs for server, segs in parsed if server == chosen]
        if len(valid) < len(parsed):
            notes.append(f"Se ignoraron {len(parsed) - len(valid)} cabecera(s) Authentication-Results de "
                         f"otro servidor distinto de «{chosen or 'sin identificador'}»: podrían ser falsas.")
        for mech, result in results.items():
            for segs in valid:
                hits = []
                for seg in segs:
                    m = re.match(rf"{mech}(?:/\d+)?\s*=\s*([a-z]+)", seg, re.I)
                    if m:
                        prop = {"spf": r"smtp\.mailfrom", "dkim": r"header\.[di]", "dmarc": r"header\.from"}[mech]
                        d = re.search(prop + r"\s*=\s*\"?([^\s;\"]+)", seg, re.I)
                        hits.append((m.group(1).lower(), d.group(1).rpartition("@")[2].lower() if d else ""))
                if hits:  # con varias firmas DKIM basta con que una valide
                    result.status, result.domain = next((h for h in hits if h[0] == "pass"), hits[0])
                    break

    if results["spf"].status == "ausente" and msg.get("Received-SPF"):
        m = re.match(r"\s*([a-z]+)", str(msg.get("Received-SPF")), re.I)
        if m:
            results["spf"].status = m.group(1).lower()
            notes.append("SPF tomado de la cabecera Received-SPF.")
    if results["dkim"].status == "ausente" and msg.get("DKIM-Signature"):
        notes.append("Hay firma DKIM-Signature, pero ningún servidor de confianza declara haberla verificado.")
    return results, notes


# --------------------------------------------------------------------------
# HTML y URLs
# --------------------------------------------------------------------------

VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input",
             "link", "meta", "source", "track", "wbr"}
HIDDEN_CSS = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])", re.I)
URL_RE = re.compile(
    r"(?:https?|hxxps?|ftp)(?:://|\[:\]//|\[://\])[^\s<>\"'`{}|^]+"
    r"|(?<![\w@./-])www\.[^\s<>\"'`{}|^]+", re.I)
DOMAIN_TEXT_RE = re.compile(r"(?:[a-z0-9-]{1,63}\.)+([a-z]{2,24}|xn--[a-z0-9-]+)(?::\d+)?(?:[/?#]\S*)?", re.I)


class LinkParser(HTMLParser):
    """Extrae enlaces, su texto visible y el texto del cuerpo HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str, bool]] = []  # url, origen, texto, oculto
        self.text: list[str] = []
        self.loose_text: list[str] = []  # texto fuera de <a>
        self._stack: list[tuple[str, bool]] = []
        self._anchor: Optional[dict] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        a = {k: v or "" for k, v in attrs}
        parent_hidden = bool(self._stack and self._stack[-1][1])
        hidden = parent_hidden or "hidden" in a or bool(HIDDEN_CSS.search(a.get("style", "")))
        if tag not in VOID_TAGS:
            self._stack.append((tag, hidden))
        if tag == "a" and "href" in a:
            self.flush_anchor()
            self._anchor = {"href": a["href"], "text": [], "img": False, "hidden": hidden}
        elif tag == "area" and "href" in a:
            self.links.append((a["href"], "enlace", "", hidden))
        elif tag == "form" and a.get("action"):
            self.links.append((a["action"], "formulario", "", False))
        elif tag in ("iframe", "embed") and a.get("src"):
            self.links.append((a["src"], "iframe", "", False))
        elif tag == "img":
            if self._anchor:
                self._anchor["img"] = True
            if a.get("src"):
                self.links.append((a["src"], "imagen", "", False))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\">]+)", a.get("content", ""), re.I)
            if m:
                self.links.append((m.group(1), "redirección", "", False))
        if tag not in ("a", "b", "i", "em", "strong", "span", "font", "u"):
            self._add_text(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self.flush_anchor()
        for i in range(len(self._stack) - 1, -1, -1):  # tolera etiquetas sin cerrar
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if not (self._stack and self._stack[-1][0] in ("script", "style", "title")):
            self._add_text(data)

    def _add_text(self, data: str) -> None:
        self.text.append(data)
        (self._anchor["text"] if self._anchor else self.loose_text).append(data)

    def flush_anchor(self) -> None:
        if self._anchor:
            text = " ".join("".join(self._anchor["text"]).split())
            empty = not text and not self._anchor["img"]
            self.links.append((self._anchor["href"], "enlace", text, self._anchor["hidden"] or empty))
            self._anchor = None


def parse_html(content: str) -> LinkParser:
    parser = LinkParser()
    try:
        parser.feed(content)
        parser.close()
    except Exception:  # HTML imposible: se conserva lo extraído hasta aquí
        pass
    parser.flush_anchor()
    return parser


def refang(text: str) -> str:
    """Revierte el 'defang' habitual (hxxp, [.]) por si el texto ya lo trae."""
    text = re.sub(r"^hxxp", "http", text, flags=re.I)
    return re.sub(r"\[(\.|:|://)\]|\((\.)\)", lambda m: m.group(1) or m.group(2), text)


def trim_url(url: str) -> str:
    """Quita la puntuación final que pertenece a la frase, no a la URL."""
    while url:
        last = url[-1]
        if last in ".,;:!?»”’*_" or (last in ")]" and url.count(last) > url.count("([" [")]".index(last)])):
            url = url[:-1]
        else:
            break
    return url


def find_text_urls(text: str) -> list[str]:
    return [trim_url(refang(m.group(0))) for m in URL_RE.finditer(text)]


def normalize_url(raw: str) -> Optional[UrlInfo]:
    """Normaliza una URL. Devuelve None si no apunta a ningún recurso externo."""
    url = re.sub(r"[\t\r\n]", "", refang(raw.strip()))
    if url.startswith("//"):
        url = "https:" + url
    m = re.match(r"([a-z][a-z0-9+.-]*):(?!\d+(?:/|$))", url, re.I)
    scheme = m.group(1).lower() if m else ""
    if not scheme:
        if not DOMAIN_TEXT_RE.fullmatch(url):
            return None  # ancla o ruta relativa
        url, scheme = "http://" + url, "http"
    if scheme in ("javascript", "data", "vbscript", "file"):
        return UrlInfo(normalized=url[:200], scheme=scheme)
    if scheme not in ("http", "https", "ftp"):
        return None  # mailto, tel, cid...
    url = url.replace("\\", "/")  # los navegadores tratan \ como /
    try:
        parts = urlsplit(url)
        host = to_ascii_host(unquote(parts.hostname or "").rstrip("."))
        port = parts.port
    except ValueError:
        return UrlInfo(normalized=url, scheme=scheme, malformed=True)
    if not host:
        return UrlInfo(normalized=url, scheme=scheme, malformed=True)
    if port == {"http": 80, "https": 443, "ftp": 21}[scheme]:
        port = None
    try:
        params = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=200)
    except ValueError:
        params = []
    domain, sub = split_domain(host)
    user = parts.netloc.rpartition("@")[0]
    netloc = (user + "@" if user else "") + (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    return UrlInfo(
        normalized=urlunsplit((scheme, netloc, parts.path or "/", parts.query, parts.fragment)),
        scheme=scheme, host=host, domain=domain, subdomain=sub, port=port,
        params=params, userinfo=bool(user),
    )


def shown_domain(text: str) -> str:
    """Dominio que aparenta el texto de un enlace, o '' si no parece URL."""
    text = text.strip()
    urls = find_text_urls(text)
    if urls:
        info = normalize_url(urls[0])
        return info.host if info else ""
    m = DOMAIN_TEXT_RE.fullmatch(text)
    files = EXT_DECOY | EXT_ARCHIVE | EXT_HTML | (EXT_EXECUTABLE - {"com"})
    if m and ("/" in text or m.group(1).lower() not in files):
        info = normalize_url(text)
        return info.host if info else ""
    return ""


class UrlCollector:
    """Acumula URLs sin duplicados, uniendo los orígenes de cada una."""

    def __init__(self) -> None:
        self.items: dict[str, UrlInfo] = {}

    def add(self, raw: str, origin: str, text: str = "", hidden: bool = False) -> None:
        info = normalize_url(raw)
        if info is None or (info.scheme == "data" and origin == "imagen"):
            return
        info = self.items.setdefault(info.normalized, info)
        if origin not in info.origins:
            info.origins.append(origin)
        info.hidden = info.hidden or hidden
        info.visible_text = info.visible_text or text

        target = info.host
        for host, param in URL_WRAPPERS.items():
            if not in_domain_set(info.host, [host]):
                continue
            inner = next((v for k, v in info.params if k == param and re.match(r"https?://", v, re.I)), "")
            if inner:
                info.wrapper = True
                self.add(inner, f"{origin} (desenvuelta)")
                inner_info = normalize_url(inner)
                target = inner_info.host if inner_info else target
        shown = shown_domain(text)
        if shown and target and registrable(shown) != registrable(target):
            info.mismatch = shown

    def add_html(self, content: str, prefix: str = "") -> LinkParser:
        parser = parse_html(content)
        for url, origin, text, hidden in parser.links:
            self.add(url, prefix + origin, text, hidden)
        for url in find_text_urls("".join(parser.loose_text)):
            self.add(url, prefix + "texto")
        return parser


# --------------------------------------------------------------------------
# Cuerpos y adjuntos
# --------------------------------------------------------------------------


def part_bytes(part: Message) -> bytes:
    """Contenido decodificado de una parte; nunca lanza excepciones."""
    try:
        if part.is_multipart():
            return b"\n".join(sub.as_bytes() for sub in part.get_payload())
        return part.get_payload(decode=True) or b""
    except Exception:
        payload = part.get_payload()
        return payload.encode("utf-8", "replace") if isinstance(payload, str) else b""


def part_filename(part: Message) -> str:
    try:
        return decode_mime(part.get_filename() or "")
    except Exception:
        return ""


def file_extension(name: str) -> str:
    # Windows ignora puntos y espacios finales: "x.exe. " se ejecuta igual.
    return os.path.splitext(name.rstrip(". "))[1].lstrip(".").strip().lower()


def build_attachment(part: Message, filename: str, data: bytes) -> Attachment:
    att = Attachment(
        filename=filename or "(sin nombre)",
        content_type=part.get_content_type(),
        size=len(data),
        extension=file_extension(filename),
        sha256=hashlib.sha256(data).hexdigest(),
        inline=part.get_content_disposition() == "inline" or bool(part.get("Content-ID")),
        is_pe=data[:2] == b"MZ",
    )
    if data[:4] == b"PK\x03\x04":  # solo se lee el índice, no se descomprime
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()[:1000]
            att.zip_members = [i.filename for i in infos]
            att.zip_encrypted = any(i.flag_bits & 0x1 for i in infos)
        except Exception:
            pass
    return att


def walk_parts(msg: Message) -> tuple[str, list[UrlInfo], list[Attachment]]:
    """Recorre el MIME y devuelve (texto visible, URLs, adjuntos)."""
    texts: list[str] = []
    urls = UrlCollector()
    attachments: list[Attachment] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.get_content_maintype() == "multipart":
            continue
        filename = part_filename(part)
        data = part_bytes(part)
        if ctype == "message/rfc822":
            attachments.append(build_attachment(part, filename or "mensaje_reenviado.eml", data))
            continue
        is_body = (ctype in ("text/plain", "text/html") and not filename
                   and part.get_content_disposition() != "attachment")
        try:
            charset = part.get_content_charset()
        except Exception:
            charset = None
        if is_body:
            content = decode_bytes(data, charset)
            if ctype == "text/html":
                texts.append("".join(urls.add_html(content).text))
            else:
                texts.append(content)
                for url in find_text_urls(content):
                    urls.add(url, "texto")
            continue
        att = build_attachment(part, filename, data)
        attachments.append(att)
        if att.extension in EXT_HTML or ctype == "text/html":
            urls.add_html(decode_bytes(data, charset), prefix="adjunto: ")
    return "\n".join(texts), list(urls.items.values()), attachments


# --------------------------------------------------------------------------
# Motor heurístico
# --------------------------------------------------------------------------


def rules_auth(rep: Report) -> list[Finding]:
    out: list[Finding] = []
    cat = "Autenticación"
    dmarc_ok = rep.auth["dmarc"].status == "pass"
    weights = {"spf": 12, "dkim": 12, "dmarc": 25}
    for mech, res in rep.auth.items():
        name, status = mech.upper(), res.status
        if status in ("pass", "bestguesspass"):
            continue
        if status in ("fail", "hardfail", "softfail"):
            pts = 8 if status == "softfail" else weights[mech]
            if mech != "dmarc" and dmarc_ok:
                out.append(Finding(cat, f"{name} no válido, pero DMARC sí", "Habitual en correos reenviados.", 2))
            else:
                out.append(Finding(cat, f"{name} fallido ({status})",
                                   "El servidor receptor no pudo validar al remitente.", pts))
        elif status == "ausente":
            out.append(Finding(cat, f"{name} ausente", "No hay resultado de verificación en las cabeceras.", 3))
        elif not dmarc_ok:
            out.append(Finding(cat, f"{name} sin validar ({status})",
                               "El dominio no publica la protección o no se pudo evaluar.", 5))
    if rep.auth["dmarc"].status in ("ausente", "none") and rep.from_addr:
        sender = registrable(addr_domain(rep.from_addr))
        passed = [r.domain for m, r in rep.auth.items() if m != "dmarc" and r.status == "pass" and r.domain]
        if passed and all(registrable(d) != sender for d in passed):
            out.append(Finding(cat, "SPF/DKIM validan un dominio distinto del From",
                               f"Validado: {', '.join(sorted(set(passed)))}. From: {sender}.", 10))
    return out


def rules_sender(rep: Report, duplicated_from: bool) -> list[Finding]:
    out: list[Finding] = []
    cat = "Remitente"
    from_dom = addr_domain(rep.from_addr)
    reply_dom = addr_domain(rep.reply_to)
    path_dom = addr_domain(rep.return_path)
    if not from_dom:
        out.append(Finding(cat, "From ausente o inválido", "No se identifica una dirección de remitente.", 10))
    if duplicated_from:
        out.append(Finding(cat, "Varias cabeceras From", "Incumple el estándar; se usa para confundir filtros.", 15))
    if from_dom and reply_dom:
        if registrable(from_dom) != registrable(reply_dom):
            free = reply_dom in FREEMAIL and from_dom not in FREEMAIL
            out.append(Finding(cat, "Reply-To apunta a otro dominio" + (" (correo gratuito)" if free else ""),
                               f"From: {rep.from_addr}. Reply-To: {rep.reply_to}.", 20 if free else 15))
        elif rep.reply_to != rep.from_addr:
            out.append(Finding(cat, "Reply-To distinto, mismo dominio",
                               f"From: {rep.from_addr}. Reply-To: {rep.reply_to}.", 0))
    if from_dom and path_dom and registrable(from_dom) != registrable(path_dom):
        ok = rep.auth["dmarc"].status == "pass"
        out.append(Finding(cat, "Return-Path de otro dominio",
                           f"Dominio de rebote: {path_dom}. Común en servicios de envío masivo.", 0 if ok else 5))
    m = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", rep.from_name)
    if m and from_dom and registrable(m.group(1)) != registrable(from_dom):
        out.append(Finding(cat, "El nombre visible muestra otra dirección",
                           f"Muestra {m.group(0)}, pero envía {rep.from_addr}.", 18))
    if from_dom and is_punycode(from_dom):
        out.append(Finding(cat, "Dominio del remitente en punycode",
                           f"{from_dom} se muestra como «{unicode_host(from_dom)}».", 15))
    missing = [h for h in ("Date", "Message-ID") if not rep.headers.get(h)]
    if missing:
        out.append(Finding(cat, "Faltan cabeceras básicas", ", ".join(missing), 3))
    return out


def rules_links(rep: Report, use_defang: bool) -> list[Finding]:
    out: list[Finding] = []
    links = [u for u in rep.urls if u.clickable]
    show = defang if use_defang else str

    def rule(title: str, points: int, hits: list[str]) -> None:
        if hits:
            unique = list(dict.fromkeys(hits))
            extra = f" (+{len(unique) - 3} más)" if len(unique) > 3 else ""
            out.append(Finding("Enlaces", title, "; ".join(unique[:3]) + extra, points))

    rule("El texto del enlace muestra otro dominio", 20,
         [f"muestra {show(u.mismatch)}, lleva a {show(u.host)}" for u in links if u.mismatch])
    rule("Enlace a una dirección IP", 20,
         [show(u.host) + (f" = {show(as_ip(u.host) or '')}" if as_ip(u.host) != u.host else "")
          for u in links if u.host and as_ip(u.host)])
    rule("Enlace con punycode (posible homógrafo)", 18,
         [f"{show(u.host)} se muestra como «{unicode_host(u.host)}»" for u in links if u.host and is_punycode(u.host)])
    rule("URL con usuario@ para disfrazar el destino", 18, [show(u.normalized) for u in links if u.userinfo])
    rule("Enlace con código o contenido incrustado", 15,
         [f"esquema {u.scheme}:" for u in links if u.scheme in ("javascript", "data", "vbscript", "file")])
    rule("Formulario dentro del correo", 12,
         [show(u.host or u.normalized) for u in links if any("formulario" in o for o in u.origins)])
    rule("Acortador de URL", 10, [show(u.host) for u in links if in_domain_set(u.host, SHORTENERS)])
    rule("Alojamiento gratuito o túnel", 8, [show(u.host) for u in links if in_domain_set(u.host, FREE_HOSTING)])
    rule("Enlace oculto o sin texto visible", 6, [show(u.host) for u in links if u.hidden and u.host])
    rule("Puerto no estándar", 5, [f"{show(u.host)}:{u.port}" for u in links if u.port])
    rule("URL malformada", 4, [show(u.normalized) for u in links if u.malformed])
    rule("Enlace sin cifrar (http)", 3, [show(u.host) for u in links if u.scheme == "http" and u.host])

    sender = registrable(addr_domain(rep.from_addr))
    if sender and sender not in FREEMAIL:
        real = [u for u in links if u.host and not u.wrapper]
        foreign = [u for u in real if u.domain != sender]
        rule("El dominio del remitente aparece como subdominio de otro", 18,
             [show(u.host) for u in foreign if (sender + ".") in u.host + "."])
        if foreign:
            every = len(foreign) == len(real)
            rule("Ningún enlace pertenece al dominio del remitente" if every
                 else "Algunos enlaces son de otros dominios", 12 if every else 4,
                 [show(u.domain) for u in foreign])
    return out


def has_double_extension(name: str) -> bool:
    parts = [p.strip().lower() for p in name.rstrip(". ").split(".")]
    risky = EXT_EXECUTABLE | EXT_CONTAINER | EXT_HTML
    return len(parts) >= 3 and parts[-1] in risky and parts[-2] in EXT_DECOY


def rules_attachments(rep: Report) -> list[Finding]:
    out: list[Finding] = []
    cat = "Adjuntos"
    for att in rep.attachments:
        name, ext = clean(att.filename, 80), att.extension
        if has_double_extension(att.filename):
            out.append(Finding(cat, "Doble extensión engañosa", f"{name}: el tipo real es .{ext}.", 50,
                               critical=ext in EXT_EXECUTABLE))
        elif ext in EXT_EXECUTABLE:
            out.append(Finding(cat, f"Adjunto ejecutable (.{ext})", name, 45))
        elif ext in EXT_CONTAINER:
            out.append(Finding(cat, f"Contenedor de alto riesgo (.{ext})", name, 30))
        elif ext in EXT_MACRO:
            out.append(Finding(cat, f"Documento con macros (.{ext})", name, 25))
        elif ext in EXT_HTML or att.content_type == "text/html":
            out.append(Finding(cat, "Adjunto HTML", f"{name}: usado para páginas de login falsas.", 25))
        elif ext in EXT_ARCHIVE:
            out.append(Finding(cat, f"Archivo comprimido (.{ext})", name, 8))
        if att.is_pe and ext not in EXT_EXECUTABLE:
            out.append(Finding(cat, "Ejecutable de Windows disfrazado",
                               f"{name}: el contenido empieza por «MZ».", 50, critical=True))
        if re.search("[\u202a-\u202e\u2066-\u2069]", att.filename):
            out.append(Finding(cat, "Nombre con caracteres de inversión de texto", name, 40, critical=True))
        inside = [m for m in att.zip_members if file_extension(m) in EXT_EXECUTABLE | EXT_CONTAINER]
        # Los .jar, .apk o .docx también son ZIP: solo interesa en comprimidos.
        if inside and ext in EXT_ARCHIVE:
            out.append(Finding(cat, "El ZIP contiene ejecutables",
                               f"{name}: {', '.join(clean(m, 60) for m in inside[:3])}", 45))
        if att.zip_encrypted:
            out.append(Finding(cat, "ZIP protegido con contraseña", f"{name}: impide el análisis antivirus.", 20))
    return out


def rules_content(subject: str, text: str) -> list[Finding]:
    haystack = fold(subject + " \n " + text[:200_000])
    hits: dict[str, str] = {}
    for group, patterns in KEYWORD_GROUPS.items():
        m = next((m for p in patterns if (m := re.search(p, haystack))), None)
        if m:
            hits[group] = m.group(0)
    if not hits:
        return []
    points = {1: 0, 2: 6, 3: 10}.get(len(hits), 15)
    title = "Lenguaje de presión combinado" if points else "Lenguaje de presión aislado"
    return [Finding("Contenido", title, "; ".join(f"{g}: «{clean(t, 60)}»" for g, t in hits.items()), points)]


def compute_score(rep: Report) -> None:
    """Aplica topes por categoría, calcula el total y asigna el nivel."""
    rep.findings.sort(key=lambda f: -f.points)
    used: dict[str, int] = {}
    for f in rep.findings:
        room = CATEGORY_CAPS[f.category] - used.get(f.category, 0)
        f.applied = max(0, min(f.points, room))
        used[f.category] = used.get(f.category, 0) + f.applied
    rep.score = min(100, sum(used.values()))
    if any(f.critical for f in rep.findings) and rep.score < THRESHOLD_HIGH:
        rep.score = THRESHOLD_HIGH
        note = f"Puntuación elevada a {THRESHOLD_HIGH} por una señal crítica."
        if note not in rep.notes:
            rep.notes.append(note)
    rep.level = ("ALTO" if rep.score >= THRESHOLD_HIGH
                 else "MEDIO" if rep.score >= THRESHOLD_MEDIUM else "BAJO")


def analyze(data: bytes, source: str = "correo", authserv_id: Optional[str] = None,
            use_defang: bool = True) -> Report:
    """Analiza un correo completo y devuelve el informe puntuado."""
    msg, has_headers = parse_message(data)
    from_name, from_addr = parse_address(msg.get("From"))
    auth, notes = parse_auth(msg, authserv_id)
    text, urls, attachments = walk_parts(msg)
    rep = Report(
        source=source, headers=extract_headers(msg), has_headers=has_headers,
        from_name=from_name, from_addr=from_addr,
        reply_to=parse_address(msg.get("Reply-To"))[1],
        return_path=parse_address(msg.get("Return-Path"))[1],
        auth=auth, urls=urls, attachments=attachments, notes=notes,
    )
    if has_headers:
        rep.findings += rules_auth(rep) + rules_sender(rep, len(msg.get_all("From", [])) > 1)
    else:
        rep.notes.append("Texto sin cabeceras: no se evalúan remitente ni SPF/DKIM/DMARC, "
                         "así que la puntuación es parcial. Usa el .eml original si puedes.")
    rep.findings += rules_links(rep, use_defang) + rules_attachments(rep)
    rep.findings += rules_content(rep.headers["Subject"], text)
    if any(p.defects for p in msg.walk()):
        rep.notes.append("El MIME tiene defectos de formato; puede faltar contenido por extraer.")
    if any(a.content_type == "message/rfc822" for a in attachments):
        rep.notes.append("Contiene otro correo adjunto. Sus enlaces y archivos se incluyen aquí, "
                         "pero analiza ese .eml por separado para evaluar su remitente.")
    compute_score(rep)
    return rep


# --------------------------------------------------------------------------
# VirusTotal (opcional)
# --------------------------------------------------------------------------


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Impide redirecciones: urllib reenviaría la clave a otro servidor."""

    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


def vt_lookup(path: str, api_key: str, timeout: float = 15) -> tuple[str, Optional[dict]]:
    """Consulta un objeto. Devuelve (estado, estadísticas)."""
    req = urllib.request.Request("https://www.virustotal.com/api/v3/" + path,
                                 headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as resp:
            body = json.load(resp)
        return "ok", body["data"]["attributes"]["last_analysis_stats"]
    except urllib.error.HTTPError as exc:
        return {404: "desconocido", 401: "clave", 403: "clave", 429: "cuota"}.get(exc.code, f"HTTP {exc.code}"), None
    except (OSError, ValueError, KeyError, TypeError):
        # No se muestra la excepción: podría arrastrar datos de la petición.
        return "error de red o respuesta no válida", None


def run_virustotal(rep: Report, api_key: str, max_queries: int, use_defang: bool) -> None:
    """Consulta hashes y URLs ya conocidos por VT. Nunca sube archivos."""
    targets: list[tuple[str, str]] = []
    for att in rep.attachments:
        if att.size and not att.content_type.startswith("image/"):
            targets.append((f"Archivo {clean(att.filename, 60)}", f"files/{att.sha256}"))
    for u in rep.urls:
        if u.host and u.clickable and not u.wrapper:
            ident = base64.urlsafe_b64encode(u.normalized.encode()).decode().rstrip("=")
            label = defang(u.normalized) if use_defang else u.normalized
            targets.append((f"URL {clean(label, 80)}", f"urls/{ident}"))
    if len(targets) > max_queries:
        rep.notes.append(f"VirusTotal: {max_queries} de {len(targets)} objetos consultados (usa --vt-max).")
    for i, (label, path) in enumerate(targets[:max_queries]):
        if i >= 4:  # la API gratuita admite 4 peticiones por minuto
            print("VirusTotal: esperando 16 s por el límite gratuito...", file=sys.stderr)
            time.sleep(16)
        status, stats = vt_lookup(path, api_key)
        if status == "ok" and stats:
            bad, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
            rep.vt.append((label, f"{bad} maliciosos, {sus} sospechosos, {sum(stats.values())} motores"))
            if bad >= 3:
                rep.findings.append(Finding("Reputación", "VirusTotal: detección múltiple",
                                            f"{label}: {bad} motores", 50, critical=True))
            elif bad or sus:
                rep.findings.append(Finding("Reputación", "VirusTotal: detección aislada",
                                            f"{label}: {bad + sus} motores. Puede ser falso positivo.", 12))
        elif status == "desconocido":
            rep.vt.append((label, "sin datos en VirusTotal (no significa que sea seguro)"))
        elif status in ("clave", "cuota"):
            rep.notes.append("VirusTotal: " + ("clave rechazada; revisa VT_API_KEY." if status == "clave"
                                               else "límite de consultas alcanzado; faltan objetos por consultar."))
            break
        else:
            rep.vt.append((label, status))
    compute_score(rep)


# --------------------------------------------------------------------------
# Salida
# --------------------------------------------------------------------------

RECOMMENDATION = {
    "BAJO": "Sin señales fuertes. Si el usuario no esperaba el correo, confirma por otro canal.",
    "MEDIO": "Revisión manual: valida al remitente por otro canal y analiza enlaces y adjuntos en un sandbox.",
    "ALTO": "Tratar como phishing: no interactuar, poner en cuarentena, buscar más destinatarios y escalar.",
}


def human_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    return f"{size / 1024:.1f} KB" if size < 1024 ** 2 else f"{size / 1024 ** 2:.1f} MB"


def finding_points(f: Finding) -> str:
    if not f.points:
        return "info"
    return f"+{f.applied}" + (f" (de {f.points})" if f.applied < f.points else "")


def url_flags(u: UrlInfo) -> str:
    text = ", ".join(u.origins)
    return text + (" · oculto" if u.hidden else "") + (" · pasarela" if u.wrapper else "")


def params_text(u: UrlInfo) -> str:
    return ", ".join(f"{k}={v}" for k, v in u.params)


def supports_color(disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # activa las secuencias ANSI en la consola de Windows
    return True


def render_terminal(rep: Report, color: bool, use_defang: bool) -> str:
    def c(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    show = defang if use_defang else str
    level_color = {"BAJO": "1;32", "MEDIO": "1;33", "ALTO": "1;31"}[rep.level]
    filled = round(rep.score / 5)
    out = ["", c("MailHook SOC", "1") + f"  |  {clean(rep.source)}", "=" * 72,
           c(f"RIESGO {rep.level}  {rep.score}/100", level_color) + "  [" + "#" * filled + "-" * (20 - filled) + "]",
           RECOMMENDATION[rep.level]]

    def section(title: str) -> None:
        out.extend(["", c(title.upper(), "1;36"), "-" * 72])

    if rep.has_headers:
        section("Cabeceras")
        for name, value in rep.headers.items():
            out.append(f"{name + ':':<24}{clean(value, 160) or c('ausente', '2')}")
        section("Autenticación")
        for mech, res in rep.auth.items():
            code = "32" if res.status == "pass" else "31" if "fail" in res.status else "33"
            out.append(f"{mech.upper():<7}" + c(f"{clean(res.status):<10}", code) + clean(res.domain))

    section(f"Hallazgos ({len(rep.findings)})")
    for f in rep.findings:
        code = "31" if f.points >= 20 else "33" if f.points >= 8 else "2"
        out.append(c(f"{finding_points(f):>12}", code) + f"  [{f.category}] {f.title}")
        out.append(" " * 14 + clean(f.detail, 240))
    if not rep.findings:
        out.append("Ninguna señal detectada.")

    section(f"URLs ({len(rep.urls)})")
    for u in rep.urls:
        out.append("- " + clean(show(u.normalized), 200))
        if u.host:
            out.append(f"    esquema: {u.scheme}  dominio: {show(u.domain)}  subdominio: {clean(u.subdomain) or '-'}")
        if u.params:
            out.append("    parámetros: " + clean(show_params(u, use_defang), 160))
        out.append(f"    origen: {url_flags(u)}" + (f"  texto: «{clean(u.visible_text, 70)}»" if u.visible_text else ""))
    if not rep.urls:
        out.append("Ninguna.")

    section(f"Adjuntos ({len(rep.attachments)})")
    for a in rep.attachments:
        out.append(f"- {clean(a.filename, 120)}" + ("  (incrustado)" if a.inline else ""))
        out.append(f"    {clean(a.content_type)}  {human_size(a.size)}  extensión: {clean(a.extension) or '-'}")
        out.append(f"    SHA-256: {a.sha256}")
    if not rep.attachments:
        out.append("Ninguno.")

    if rep.vt:
        section("VirusTotal")
        out.extend(f"- {label}\n    {clean(result)}" for label, result in rep.vt)
    if rep.notes:
        section("Notas")
        out.extend(f"- {clean(n)}" for n in rep.notes)
    out.append("")
    return "\n".join(out)


def show_params(u: UrlInfo, use_defang: bool) -> str:
    text = params_text(u)
    return re.sub(r"http(s?)://", r"hxxp\1://", text, flags=re.I) if use_defang else text


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MailHook SOC: riesgo @@LEVEL@@</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--ink:#1b2430;--dim:#5b6675;--line:#dde1e7;--off:#d5dae1;--red:#c62828;--amber:#a86200;--green:#1f7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b2129;--ink:#e6eaf0;--dim:#9aa6b5;--line:#2e3742;--off:#333d49;--red:#ff7b72;--amber:#f0b04c;--green:#5fce84}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1040px;margin:0 auto;padding:32px 16px 48px}
h1{font-size:20px;margin:0}h2{font-size:18px;margin:32px 0 8px}
.dim{color:var(--dim)}.risk{display:flex;gap:24px;align-items:center;margin-top:16px;padding:24px;background:var(--card);border:1px solid var(--line);border-radius:8px}
.lights{display:flex;flex-direction:column;gap:8px;padding:8px;background:#1b2430;border-radius:24px}
.lights i{width:28px;height:28px;border-radius:50%;background:#44505f}
.lights .r{background:#ef4444}.lights .a{background:#f5a623}.lights .g{background:#34c463}
.score{font-size:32px;font-weight:700;line-height:1.2}
.alto{color:var(--red)}.medio{color:var(--amber)}.bajo{color:var(--green)}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 12px;border-bottom:1px solid var(--line);overflow-wrap:anywhere;min-width:120px}
tbody tr:last-child>*{border-bottom:0}th{color:var(--dim);font-weight:600}
td.n{white-space:nowrap;font-weight:600;font-variant-numeric:tabular-nums}
code{font:13px/1.5 ui-monospace,Consolas,monospace}p{margin:8px 0}
@media print{body{background:#fff}main{padding:0}.wrap{overflow:visible}}
</style></head><body><main>
<h1>MailHook SOC</h1><div class="dim">@@SOURCE@@ · @@DATE@@</div>
<section class="risk"><div class="lights" role="img" aria-label="Semáforo: riesgo @@LEVEL@@">@@LIGHTS@@</div>
<div><div class="score @@CLASS@@">Riesgo @@LEVEL@@: @@SCORE@@/100</div><p>@@ADVICE@@</p></div></section>
@@BODY@@
<p class="dim">Análisis estático: no se ha visitado ningún enlace ni ejecutado ningún adjunto. Una puntuación baja no garantiza que el correo sea seguro.</p>
</main></body></html>
"""


def render_html(rep: Report, use_defang: bool) -> str:
    """Genera un informe HTML autocontenido, sin scripts ni enlaces activos."""
    show = defang if use_defang else str

    def e(value: object, limit: int = 0) -> str:
        return html.escape(clean(value, limit), quote=True)

    def table(head: list[str], rows: list[list[str]], empty: str) -> str:
        if not rows:
            return f"<p class='dim'>{empty}</p>"
        th = "".join(f"<th scope='col'>{h}</th>" for h in head)
        body = "".join("<tr>" + "".join(r if r.startswith("<td") else f"<td>{r}</td>" for r in row) + "</tr>"
                       for row in rows)
        return f"<div class='wrap'><table>{'<thead><tr>' + th + '</tr></thead>' if head else ''}<tbody>{body}</tbody></table></div>"

    def tone(points: int) -> str:
        return "alto" if points >= 20 else "medio" if points >= 8 else "dim"

    parts = [f"<h2>Hallazgos ({len(rep.findings)})</h2>",
             table(["Puntos", "Categoría", "Señal", "Detalle"],
                   [[f"<td class='n {tone(f.points)}'>{finding_points(f)}</td>", e(f.category), e(f.title), e(f.detail, 400)]
                    for f in rep.findings], "Ninguna señal detectada.")]
    if rep.has_headers:
        parts += ["<h2>Autenticación</h2>",
                  table(["Mecanismo", "Resultado", "Dominio"],
                        [[m.upper(), f"<td class='n {'bajo' if r.status == 'pass' else 'alto' if 'fail' in r.status else 'medio'}'>{e(r.status)}</td>",
                          e(r.domain) or "-"] for m, r in rep.auth.items()], ""),
                  "<h2>Cabeceras</h2>",
                  table([], [[f"<strong>{e(k)}</strong>", e(v, 1000) or "<span class='dim'>ausente</span>"]
                             for k, v in rep.headers.items()], "")]
    parts += [f"<h2>URLs ({len(rep.urls)})</h2>",
              table(["URL", "Dominio", "Subdominio", "Parámetros", "Origen y texto"],
                    [[f"<code>{e(show(u.normalized), 400)}</code>", e(show(u.domain)) or "-", e(u.subdomain) or "-",
                      e(show_params(u, use_defang), 200) or "-",
                      e(url_flags(u)) + (f"<br>«{e(u.visible_text, 120)}»" if u.visible_text else "")]
                     for u in rep.urls], "Ninguna."),
              f"<h2>Adjuntos ({len(rep.attachments)})</h2>",
              table(["Archivo", "Extensión", "Tipo", "Tamaño", "SHA-256"],
                    [[e(a.filename, 200), e(a.extension) or "-", e(a.content_type), human_size(a.size),
                      f"<code>{a.sha256}</code>"] for a in rep.attachments], "Ninguno.")]
    if rep.vt:
        parts += ["<h2>VirusTotal</h2>", table(["Objeto", "Resultado"], [[e(a), e(b)] for a, b in rep.vt], "")]
    if rep.notes:
        parts += ["<h2>Notas</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in rep.notes) + "</ul>"]

    lights = "".join(f"<i class='{cls}'></i>" if rep.level == lvl else "<i></i>"
                     for lvl, cls in (("ALTO", "r"), ("MEDIO", "a"), ("BAJO", "g")))
    values = {
        "LEVEL": rep.level, "CLASS": rep.level.lower(), "SCORE": str(rep.score), "LIGHTS": lights,
        "SOURCE": e(rep.source), "DATE": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "ADVICE": RECOMMENDATION[rep.level], "BODY": "\n".join(parts),
    }
    # Una sola pasada: un correo que contenga "@@BODY@@" no altera la plantilla.
    return re.sub(r"@@([A-Z]+)@@", lambda m: values[m.group(1)], HTML_TEMPLATE)


# --------------------------------------------------------------------------
# Línea de comandos
# --------------------------------------------------------------------------


WEB_PAGE = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MailHook SOC</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--ink:#1b2430;--dim:#5b6675;--line:#c3cad4;--accent:#1f5fbf;--on:#fff;--red:#c62828}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b2129;--ink:#e6eaf0;--dim:#9aa6b5;--line:#465261;--accent:#8ab4f8;--on:#12161c;--red:#ff7b72}}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{width:100%;max-width:760px;margin:0 auto;padding:32px 16px}
h1{font-size:24px;margin:0 0 4px}p{margin:0 0 24px;color:var(--dim)}
#drop{display:block;padding:56px 24px;text-align:center;background:var(--card);border:2px dashed var(--line);border-radius:8px;cursor:pointer}
#drop strong{display:block;font-size:20px}#drop span{color:var(--dim)}
#drop.over{border-color:var(--accent);border-style:solid}
#file{position:absolute;opacity:0;width:1px;height:1px}
#file:focus-visible+#drop,textarea:focus-visible,button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
label.t{display:block;margin:24px 0 8px;font-weight:600}
textarea{width:100%;height:200px;padding:12px;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;font:14px/1.5 ui-monospace,Consolas,monospace;resize:vertical}
button{min-height:44px;margin-top:12px;padding:0 20px;font:inherit;font-weight:600;border-radius:8px;border:1px solid var(--accent);background:var(--accent);color:var(--on);cursor:pointer}
button.s{background:transparent;color:var(--accent)}button:disabled{opacity:.6;cursor:wait}
#msg{min-height:24px;margin-top:16px;color:var(--red)}
#bar{display:flex;gap:12px;padding:12px 16px;border-bottom:1px solid var(--line)}#bar button{margin:0}
#result{flex:1;display:flex;flex-direction:column}iframe{flex:1;width:100%;min-height:calc(100vh - 69px);border:0}
</style></head><body>
<main id="input"><h1>MailHook SOC</h1>
<p>El correo se analiza en tu ordenador. No se abren enlaces ni adjuntos.</p>
<input type="file" id="file" accept=".eml,.txt,message/rfc822">
<label id="drop" for="file"><strong>Arrastra aquí el correo (.eml)</strong><span>o haz clic para elegirlo</span></label>
<label class="t" for="text">O pega el texto del correo</label>
<textarea id="text" spellcheck="false"></textarea>
<button id="go">Analizar texto</button><div id="msg" role="alert"></div></main>
<section id="result" hidden><div id="bar"><button id="again">Analizar otro correo</button>
<button id="save" class="s">Descargar informe</button></div>
<iframe id="report" sandbox="" title="Informe del análisis"></iframe></section>
<script nonce="@@NONCE@@">
const $=id=>document.getElementById(id);let page="";
fetch("vivo").then(async r=>{const d=r.body.getReader();while(!(await d.read()).done);}).catch(()=>{});
async function analyze(body,name){
  $("msg").textContent="";$("go").disabled=true;$("go").textContent="Analizando…";
  try{
    const r=await fetch("analizar",{method:"POST",headers:{"X-Filename":encodeURIComponent(name)},body});
    const t=await r.text();
    if(!r.ok)throw new Error(t);
    page=t;$("report").srcdoc=t;$("input").hidden=true;$("result").hidden=false;$("again").focus();
  }catch(e){$("msg").textContent=e instanceof TypeError?"No hay conexión con MailHook. Cierra esta ventana y vuelve a abrirlo.":e.message}
  $("go").disabled=false;$("go").textContent="Analizar texto";
}
$("go").onclick=()=>{const t=$("text").value;if(t.trim())analyze(t,"texto pegado");else{$("msg").textContent="Pega primero el texto del correo.";$("text").focus()}};
$("file").onchange=e=>{const f=e.target.files[0];if(f)analyze(f,f.name);e.target.value=""};
$("again").onclick=()=>{$("result").hidden=true;$("input").hidden=false;$("text").value="";$("report").srcdoc="";$("file").focus()};
$("save").onclick=()=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([page],{type:"text/html"}));a.download="informe_mailhook.html";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
addEventListener("dragover",e=>{e.preventDefault();$("drop").classList.add("over")});
addEventListener("dragleave",e=>{if(!e.relatedTarget)$("drop").classList.remove("over")});
addEventListener("drop",e=>{
  e.preventDefault();$("drop").classList.remove("over");
  if($("input").hidden)$("again").click();
  const f=e.dataTransfer.files[0],t=e.dataTransfer.getData("text/plain");
  if(f)analyze(f,f.name);else if(t.trim()){$("text").value=t;analyze(t,"texto pegado")}
  else $("msg").textContent="Eso no es un archivo. Descarga el correo como .eml y arrástralo desde la carpeta.";
});
</script></body></html>
"""


class AppServer(ThreadingHTTPServer):
    """Motor interno de la ventana. Se apaga solo cuando esta se cierra."""

    grace = 3.0             # margen para recargar la página
    startup_timeout = 120.0  # por si la ventana no llega a abrirse

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.lock = threading.Lock()
        self.windows = 0
        self.deadline = time.monotonic() + self.startup_timeout

    def window_opened(self) -> None:
        with self.lock:
            self.windows += 1

    def window_closed(self) -> None:
        with self.lock:
            self.windows -= 1
            self.deadline = time.monotonic() + self.grace

    def watch(self) -> None:
        while True:
            time.sleep(0.3)
            with self.lock:
                if self.windows == 0 and time.monotonic() > self.deadline:
                    break
        self.shutdown()


def make_server(args: argparse.Namespace) -> tuple[AppServer, str]:
    """Prepara el motor. Solo es accesible desde este equipo y con un token."""
    token = secrets.token_urlsafe(16)
    base = f"/{token}/"

    class Handler(BaseHTTPRequestHandler):
        def reply(self, code: int, body: str, kind: str = "text/plain", nonce: str = "") -> None:
            data = body.encode("utf-8", "replace")
            script = f" script-src 'nonce-{nonce}';" if nonce else ""
            self.send_response(code)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                             f"connect-src 'self';{script} base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def keep_alive(self) -> None:
            """Mantiene una conexión mientras la ventana siga abierta."""
            self.server.window_opened()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                while True:
                    self.wfile.write(b".")
                    time.sleep(0.5)
            except OSError:
                pass
            finally:
                self.server.window_closed()

        def do_GET(self) -> None:
            if self.path == base + "vivo":
                return self.keep_alive()
            if self.path != base:
                return self.reply(404, "No encontrado")
            nonce = secrets.token_urlsafe(16)
            self.reply(200, WEB_PAGE.replace("@@NONCE@@", nonce), "text/html", nonce)

        def do_POST(self) -> None:
            if self.path != base + "analizar":
                return self.reply(404, "No encontrado")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_INPUT_BYTES:
                self.close_connection = True
                return self.reply(413, "El correo supera el límite de 50 MB.")
            data = self.rfile.read(length)
            try:
                check_input(data)
                name = unquote(self.headers.get("X-Filename", "correo"))
                rep = analyze(data, name, args.authserv_id, not args.no_defang)
                if args.vt:
                    query_virustotal(rep, args)
            except ValueError as exc:
                return self.reply(400, f"No se pudo analizar: {exc}.")
            except Exception as exc:
                return self.reply(500, f"Error interno al analizar el correo ({type(exc).__name__}).")
            print(f"{rep.level:<6} {rep.score:>3}/100  {clean(rep.source, 80)}")
            self.reply(200, render_html(rep, not args.no_defang), "text/html")

        def log_message(self, *_: object) -> None:
            pass

    server = AppServer(("127.0.0.1", 0), Handler)
    return server, f"http://127.0.0.1:{server.server_port}{base}"


def open_window(url: str) -> None:
    """Abre una ventana propia con Edge o Chrome; si no están, una pestaña."""
    candidates = []
    for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        root = os.environ.get(var)
        if root:
            candidates += [os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
                           os.path.join(root, "Google", "Chrome", "Application", "chrome.exe")]
    candidates += [shutil.which(n) or "" for n in ("microsoft-edge", "google-chrome", "chromium")]
    for exe in sorted(filter(os.path.isfile, candidates), key=lambda p: "edge" not in p.lower()):
        try:
            subprocess.Popen([exe, f"--app={url}", "--window-size=1000,800"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            continue
    webbrowser.open(url)


def run_app(args: Optional[argparse.Namespace] = None) -> int:
    """Abre la aplicación y termina cuando se cierra la ventana."""
    server, url = make_server(args or build_parser().parse_args([]))
    print("MailHook SOC abierto. Para salir, cierra su ventana.", flush=True)
    threading.Thread(target=server.watch, daemon=True).start()
    open_window(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print("MailHook cerrado.")
    return 0


def query_virustotal(rep: Report, args: argparse.Namespace) -> None:
    """Consulta VirusTotal si hay una clave válida; si no, lo anota."""
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        rep.notes.append("VirusTotal omitido: no existe la variable de entorno VT_API_KEY.")
    elif not re.fullmatch(r"[A-Za-z0-9]+", api_key):
        rep.notes.append("VirusTotal omitido: VT_API_KEY tiene un formato no válido.")
    else:
        run_virustotal(rep, api_key, max(0, args.vt_max), not args.no_defang)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mailhook.py", description="Triaje estático de correos sospechosos.")
    p.add_argument("archivo", nargs="?", help="archivo .eml o de texto; «-» lee la consola; si se omite, abre la aplicación")
    p.add_argument("--html", metavar="RUTA", help="guarda además un informe HTML autocontenido")
    p.add_argument("--vt", action="store_true", help="consulta VirusTotal (requiere la variable VT_API_KEY)")
    p.add_argument("--vt-max", type=int, default=4, metavar="N", help="máximo de consultas a VirusTotal (4)")
    p.add_argument("--authserv-id", metavar="ID", help="servidor de confianza en Authentication-Results")
    p.add_argument("--no-defang", action="store_true", help="muestra las URLs activas, sin hxxp ni [.]")
    p.add_argument("--no-color", action="store_true", help="desactiva los colores ANSI")
    p.add_argument("--version", action="version", version=f"MailHook SOC {VERSION}")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # consolas sin UTF-8
    if not args.archivo and not args.html and sys.stdin.isatty():
        return run_app(args)
    try:
        data, source = read_input(args.archivo)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print(f"Error: no se pudo leer el correo: {exc}", file=sys.stderr)
        return 2

    use_defang = not args.no_defang
    rep = analyze(data, source, args.authserv_id, use_defang)
    if args.vt:
        query_virustotal(rep, args)

    print(render_terminal(rep, supports_color(args.no_color), use_defang))
    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(render_html(rep, use_defang))
        except OSError as exc:
            print(f"Error: no se pudo guardar el informe: {exc}", file=sys.stderr)
            return 2
        print(f"Informe HTML guardado en: {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
