"""
ECDSA P-256 exposure check (certificate chains, signature and key exchange)

Chrome and Edge announced (December 3/4, 2026) that from March 15, 2027 they
stop trusting CA keys using ECDSA P-256 (secp256r1). There is no CVE. This
module reports where such a CA key sits in a served chain, where the server's
own key is P-256 (recommendation only), and records protocol/cipher hardening.

Passive only: ordinary TLS handshakes on port 443. Nothing is exploited, no
signature or key is attacked. Certificates are read with the openssl CLI,
protocol/cipher/group support with a bare ClientHello that is dropped after the
ServerHello.
"""

import ipaddress
import logging
import os
import re
import socket
import ssl
import struct
import subprocess  # nosec B404
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from yads.core.base import BaseScannerModule
from yads.modules.http_version_scanner import _clean_domain

logger = logging.getLogger(__name__)

TIMEOUT = 8
DISTRUST_DATE = datetime(2027, 3, 15, tzinfo=timezone.utc)
P256 = "ECDSA P-256"
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)

# Handshake variants: a server may hold an ECDSA and an RSA certificate.
VARIANTS = {
    "default": [],
    "ecdsa": ["-sigalgs", "ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512",
              "-cipher", "aECDSA:@SECLEVEL=0"],
    "rsa": ["-sigalgs", "RSA-PSS+SHA256:RSA-PSS+SHA384:RSA+SHA256:RSA+SHA384",
            "-cipher", "aRSA:@SECLEVEL=0"],
}

MODERN_12 = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F]
OLD_SUITES = [0xC009, 0xC013, 0xC00A, 0xC014, 0x002F, 0x0035, 0x000A]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
HYBRID, X25519, SECP256, SECP384 = 0x11EC, 0x001D, 0x0017, 0x0018

# name -> (record version, suites). A ServerHello means the server accepts it.
WEAK_PROBES = {
    "TLS 1.0": (0x0301, OLD_SUITES),
    "TLS 1.1": (0x0302, OLD_SUITES),
    "3DES": (0x0303, [0x000A, 0xC008, 0xC012, 0x0016]),
    "RC4": (0x0303, [0x0004, 0x0005, 0xC007, 0xC011]),
    "NULL/anonym": (0x0303, [0x0001, 0x0002, 0x003B, 0x0034, 0xC018]),
    "RSA-Schlüsseltransport (ohne PFS)": (0x0303, [0x009C, 0x009D, 0x002F, 0x0035, 0x003C]),
}


# --- certificates ------------------------------------------------------------

def key_name(cert: x509.Certificate) -> str:
    try:
        k = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "unbekannt"
    if isinstance(k, ec.EllipticCurvePublicKey):
        return {"secp256r1": P256, "secp384r1": "ECDSA P-384",
                "secp521r1": "ECDSA P-521"}.get(k.curve.name, "ECDSA " + k.curve.name)
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA {k.key_size}"
    return type(k).__name__.replace("PublicKey", "")


def _spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _name(name: x509.Name) -> str:
    for oid in (x509.NameOID.COMMON_NAME, x509.NameOID.ORGANIZATIONAL_UNIT_NAME,
                x509.NameOID.ORGANIZATION_NAME):
        v = name.get_attributes_for_oid(oid)
        if v:
            org = name.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
            extra = f" ({org[0].value})" if org and org[0].value != v[0].value else ""
            return f"{v[0].value}{extra}"
    return name.rfc4514_string()


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    if child.issuer != parent.subject:
        return False
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False


@lru_cache(maxsize=1)
def trust_store() -> Tuple[x509.Certificate, ...]:
    path = os.environ.get("SSL_CERT_FILE") or ssl.get_default_verify_paths().cafile \
        or "/etc/ssl/certs/ca-certificates.crt"
    with open(path, encoding="ascii", errors="ignore") as f:
        pems = _PEM.findall(f.read())
    roots = []
    for pem in pems:
        try:
            roots.append(x509.load_pem_x509_certificate(pem.encode()))
        except ValueError:
            continue
    return tuple(roots)


def walk_chain(sent: List[x509.Certificate],
               roots: Tuple[x509.Certificate, ...]) -> Dict[str, Any]:
    """Follow leaf -> issuer through the served certificates and the local roots.

    Certificates the server sends but that are not on this path are ignored."""
    anchors = {(r.subject.public_bytes(), _spki(r)) for r in roots}
    cur, seen, cas, anchored = sent[0], {0}, [], False
    while not anchored:
        nxt = next((i for i, c in enumerate(sent) if i not in seen and _issued_by(cur, c)), None)
        if nxt is not None:
            seen.add(nxt)
            cur = sent[nxt]
            anchored = (cur.subject.public_bytes(), _spki(cur)) in anchors
            cas.append({"name": _name(cur.subject), "key": key_name(cur), "source": "server"})
            continue
        root = next((r for r in roots if _issued_by(cur, r)), None)
        if root is None:
            break
        anchored = True
        if root.subject != cur.subject:
            cas.append({"name": _name(root.subject), "key": key_name(root), "source": "truststore"})
    # Where the path breaks, the signature still tells the missing issuer's key type.
    gap = ""
    if not anchored:
        oid = cur.signature_algorithm_oid.dotted_string
        gap = ("self-signed" if _issued_by(cur, cur) else
               "ECDSA" if oid.startswith("1.2.840.10045.4") else
               "RSA" if oid.startswith("1.2.840.113549.1.1") else "other")
    return {"cas": cas, "anchored": anchored, "gap": gap}


def _utc(cert: x509.Certificate, attr: str) -> datetime:
    v = getattr(cert, attr + "_utc", None)
    return v or getattr(cert, attr).replace(tzinfo=timezone.utc)


def name_matches(host: str, names: List[str]) -> bool:
    host = host.lower().rstrip(".")
    parent = host.split(".", 1)[1] if "." in host else ""
    return any(n.lower() == host or (n.startswith("*.") and n[2:].lower() == parent)
               for n in names)


def describe_chain(pems: List[str], host: str,
                   roots: Tuple[x509.Certificate, ...]) -> Dict[str, Any]:
    sent = [x509.load_pem_x509_certificate(p.encode()) for p in pems]
    leaf = sent[0]
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = san.value.get_values_for_type(x509.DNSName)
    except (x509.ExtensionNotFound, ValueError):
        names = []
    return {
        "subject": _name(leaf.subject), "issuer": _name(leaf.issuer),
        "leaf_key": key_name(leaf),
        "not_after": _utc(leaf, "not_valid_after"),
        "name_ok": name_matches(host, names),
        "serial": format(leaf.serial_number, "x"),
        **walk_chain(sent, roots),
    }


# --- handshakes --------------------------------------------------------------

def openssl_handshake(host: str, ip: str, extra: List[str]) -> Optional[Dict[str, Any]]:
    addr = f"[{ip}]:443" if ":" in ip else f"{ip}:443"
    cmd = ["openssl", "s_client", "-connect", addr, "-servername", host, "-showcerts"] + extra
    try:
        out = subprocess.run(cmd, input=b"", capture_output=True,  # nosec B603
                             timeout=TIMEOUT).stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace")
    return parse_s_client(out)


def parse_s_client(out: str) -> Optional[Dict[str, Any]]:
    pems = _PEM.findall(out)
    if not pems:
        return None

    def grab(pattern: str) -> str:
        m = re.search(pattern, out)
        return m.group(1).strip() if m else ""

    return {
        "pems": pems,
        "version": grab(r"New, (TLSv[\d.]+|SSLv3),"),
        "cipher": grab(r"Cipher is (\S+)"),
        "sig_type": grab(r"Peer signature type: (.+)"),
        "sig_digest": grab(r"Peer signing digest: (.+)"),
        "temp_key": grab(r"Server Temp Key: (.+)"),
    }


def _ext(kind: int, data: bytes) -> bytes:
    return struct.pack("!HH", kind, len(data)) + data


def _vec16(values: List[int]) -> bytes:
    return struct.pack("!H", 2 * len(values)) + b"".join(struct.pack("!H", v) for v in values)


def client_hello(host: str, version: int, suites: List[int], groups: List[int]) -> bytes:
    """ClientHello; version 0x0304 sends an empty key_share (server answers with
    HelloRetryRequest naming its group)."""
    sni = host.encode("idna")
    exts = _ext(0, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni)
    exts += _ext(10, _vec16(groups)) + _ext(11, b"\x01\x00")
    if version >= 0x0303:
        exts += _ext(13, _vec16([0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
                                 0x0601, 0x0203, 0x0201]))
    if version == 0x0304:
        exts += _ext(43, b"\x02\x03\x04") + _ext(51, b"\x00\x00")
    sid = os.urandom(32)
    body = (struct.pack("!H", min(version, 0x0303)) + os.urandom(32) + bytes([len(sid)]) + sid
            + _vec16(suites) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello(data: bytes) -> Optional[Dict[str, int]]:
    """First TLS record(s) -> {version, cipher, group}; None for alert/garbage."""
    if len(data) < 9 or data[0] != 0x16 or data[5] != 0x02:
        return None
    try:
        p = 9
        version = struct.unpack_from("!H", data, p)[0]
        p += 2 + 32
        p += 1 + data[p]
        cipher = struct.unpack_from("!H", data, p)[0]
        p += 3
        group = 0
        end = 9 + int.from_bytes(data[6:9], "big")
        if p < end:
            p += 2
            while p + 4 <= min(end, len(data)):
                kind, size = struct.unpack_from("!HH", data, p)
                p += 4
                if kind == 43:
                    version = struct.unpack_from("!H", data, p)[0]
                elif kind == 51:
                    group = struct.unpack_from("!H", data, p)[0]
                p += size
        return {"version": version, "cipher": cipher, "group": group}
    except (IndexError, struct.error):
        return None


def probe(host: str, ip: str, version: int, suites: List[int],
          groups: Optional[List[int]] = None) -> Optional[bool]:
    """True = accepted, False = refused, None = no answer (undecided)."""
    try:
        with socket.create_connection((ip, 443), timeout=TIMEOUT) as s:
            s.sendall(client_hello(host, version, suites, groups or [X25519, SECP256, SECP384]))
            data = b""
            while len(data) < 5 or len(data) < 5 + struct.unpack_from("!H", data, 3)[0]:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except ConnectionResetError:
        return False
    except (OSError, UnicodeError):
        return None
    hello = parse_server_hello(data)
    if not hello:
        return False
    if hello["version"] != version or hello["cipher"] not in suites:
        return False
    return not hello["group"] or hello["group"] in (groups or [hello["group"]])


# --- evaluation (pure) -------------------------------------------------------

def p256_status(chains: List[Dict[str, Any]]) -> str:
    """Worst case over all served certificate variants.

    ca_served   P-256 CA certificate sent by the server, publicly anchored (proven)
    ca_root     only the root taken from the local trust store is P-256
    private_ca  P-256 CA, but no public trust anchor found
    unknown     chain cannot be completed, no P-256 CA seen
    leaf_only   CA keys fine, the server key is P-256
    clean       no ECDSA P-256 anywhere
    """
    if not chains:
        return "no_tls"
    public = [c for c in chains if c["anchored"]]
    if any(ca["key"] == P256 and ca["source"] == "server" for c in public for ca in c["cas"]):
        return "ca_served"
    if any(ca["key"] == P256 for c in public for ca in c["cas"]):
        return "ca_root"
    if any(ca["key"] == P256 for c in chains for ca in c["cas"]):
        return "private_ca"
    if len(public) < len(chains):
        return "unknown"
    return "leaf_only" if any(c["leaf_key"] == P256 for c in chains) else "clean"


def build_findings(status: str, chains: List[Dict[str, Any]], weak: List[str],
                   pqc: Optional[bool], now: datetime) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(sev: str, title: str, text: str) -> None:
        out.append({"severity": sev, "title": title, "description": text})

    bad = ", ".join(sorted({f"{ca['name']}" for c in chains for ca in c["cas"] if ca["key"] == P256}))
    replace = (" Recommended: obtain a certificate chaining only through RSA or ECDSA P-384 "
               "CA keys before March 15, 2027.")
    if status == "ca_served":
        add("high", "Certificate chain uses an ECDSA P-256 CA key",
            f"Served chain contains {bad}. Chrome and Edge announced distrust from "
            f"March 15, 2027.{replace}")
    elif status == "ca_root":
        add("medium", "Certificate chain probably ends at an ECDSA P-256 root",
            f"Root from the local trust store: {bad}. Browser path building may differ; "
            f"verify in the browser.{replace}")
    elif status == "private_ca":
        add("low", "ECDSA P-256 CA key in a chain without public trust anchor",
            f"CA: {bad}. Whether the browser change applies to private CAs is not stated.")
    elif status == "unknown":
        add("low", "Certificate chain could not be completed",
            "Incomplete chain or private CA; the CA keys cannot be judged from outside.")
    if any(c["leaf_key"] == P256 for c in chains):
        add("low", "Server key is ECDSA P-256",
            "Not part of the distrust date. Google recommends moving server keys off P-256.")
    if chains and min(c["not_after"] for c in chains) < now:
        add("high", "Certificate expired", "At least one served certificate has expired.")
    elif chains and (min(c["not_after"] for c in chains) - now).days <= 30:
        add("medium", "Certificate expires within 30 days", "Renewal recommended.")
    if chains and not any(c["name_ok"] for c in chains):
        add("low", "Certificate does not cover the host name",
            "Possibly a default certificate of the platform.")
    if weak:
        sev = "medium" if set(weak) - {"RSA-Schlüsseltransport (ohne PFS)"} else "low"
        add(sev, "Outdated TLS protocol or cipher accepted", "Accepted: " + ", ".join(weak))
    if pqc is False:
        add("info", "No hybrid post-quantum key exchange (X25519MLKEM768)",
            "Recommended by Google and Microsoft.")
    return out


# --- module ------------------------------------------------------------------

def resolve(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))


def inspect(host: str, ip: str) -> Dict[str, Any]:
    """All handshakes against one address."""
    roots = trust_store()
    shakes: Dict[str, Dict[str, Any]] = {}
    # second try: old servers need OpenSSL's security level 0 (TLS 1.0/1.1)
    default = (openssl_handshake(host, ip, VARIANTS["default"])
               or openssl_handshake(host, ip, ["-cipher", "ALL:@SECLEVEL=0", "-legacy_renegotiation"]))
    if default:
        shakes["default"] = default
        for name in ("ecdsa", "rsa"):
            hs = openssl_handshake(host, ip, VARIANTS[name])
            if hs:
                shakes[name] = hs
    chains, serials = [], set()
    for name, hs in shakes.items():
        try:
            chain = describe_chain(hs["pems"], host, roots)
        except (ValueError, UnsupportedAlgorithm) as e:
            logger.debug("ecdsa_p256_check: %s unparsable chain: %s", host, e)
            continue
        if chain["serial"] not in serials:
            serials.add(chain["serial"])
            chains.append({"variant": name, **chain})
    weak: List[str] = []
    pqc = tls13 = tls12 = other_group = None
    if shakes:
        weak = [n for n, (v, s) in WEAK_PROBES.items() if probe(host, ip, v, s)]
        tls12 = probe(host, ip, 0x0303, MODERN_12)
        tls13 = probe(host, ip, 0x0304, TLS13_SUITES, [X25519, SECP256, SECP384])
        if tls13:
            pqc = probe(host, ip, 0x0304, TLS13_SUITES, [HYBRID])
            other_group = probe(host, ip, 0x0304, TLS13_SUITES, [X25519, SECP384])
        elif tls13 is False:
            pqc = False
    d = shakes.get("default", {})
    return {
        "handshake": bool(shakes), "chains": chains, "weak": weak, "pqc": pqc,
        "tls13": tls13, "tls12": tls12, "kex_beyond_p256": other_group,
        "cipher": d.get("cipher", ""), "version": d.get("version", ""),
        "temp_key": d.get("temp_key", ""),
        "signature": " ".join(filter(None, [d.get("sig_type"), d.get("sig_digest")])),
    }


class EcdsaP256Check(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "ecdsa_p256_check"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        host = _clean_domain(target)
        ips = resolve(host)
        result: Dict[str, Any] = {"domain": host, "ip": ips[0] if ips else "", "reachable": False,
                                  "status": "no_dns", "findings": []}
        if not ips:
            return result
        if not all(ipaddress.ip_address(i).is_global for i in ips):
            result["status"] = "internal_ip"
            return result
        obs = inspect(host, ips[0])
        status = p256_status(obs["chains"])
        result.update(obs, status=status, reachable=obs["handshake"])
        result["findings"] = build_findings(status, obs["chains"], obs["weak"], obs["pqc"],
                                            datetime.now(timezone.utc))
        for c in result["chains"]:
            c["not_after"] = c["not_after"].strftime("%Y-%m-%d")
        return result
