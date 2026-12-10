from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from yads.modules.ecdsa_p256_check import (
    P256, build_findings, client_hello, name_matches, p256_status,
    parse_s_client, parse_server_hello, walk_chain,
)

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def _cert(cn, curve=ec.SECP384R1, issuer=None):
    key = ec.generate_private_key(curve())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name)
            .issuer_name(issuer[0].subject if issuer else name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=90))
            .sign(issuer[1] if issuer else key, hashes.SHA256()))
    return cert, key


def _chain(cas, leaf_key="ECDSA P-384", anchored=True):
    return {"cas": cas, "anchored": anchored, "leaf_key": leaf_key, "name_ok": True,
            "not_after": NOW + timedelta(days=90)}


def test_walk_finds_served_p256_intermediate_and_root():
    root = _cert("root")
    inter = _cert("inter", ec.SECP256R1, root)
    leaf = _cert("leaf", issuer=inter)
    res = walk_chain([leaf[0], inter[0]], (root[0],))
    assert res["anchored"]
    assert [(c["key"], c["source"]) for c in res["cas"]] == [
        (P256, "server"), ("ECDSA P-384", "truststore")]


def test_walk_ignores_unrelated_p256_certificate():
    root = _cert("root")
    inter = _cert("inter", issuer=root)
    leaf = _cert("leaf", issuer=inter)
    stray = _cert("stray", ec.SECP256R1)
    res = walk_chain([leaf[0], stray[0], inter[0]], (root[0],))
    assert all(c["key"] != P256 for c in res["cas"])


def test_walk_without_anchor():
    inter = _cert("inter", ec.SECP256R1, _cert("private root"))
    leaf = _cert("leaf", issuer=inter)
    res = walk_chain([leaf[0], inter[0]], ())
    assert not res["anchored"] and res["cas"][0]["key"] == P256
    # missing intermediate: the leaf's ECDSA signature hints at the issuer key type
    assert walk_chain([leaf[0]], ())["gap"] == "ECDSA"
    assert walk_chain([_cert("self")[0]], ())["gap"] == "self-signed"


def test_status():
    served = {"name": "I", "key": P256, "source": "server"}
    root = {"name": "R", "key": P256, "source": "truststore"}
    ok = {"name": "O", "key": "RSA 2048", "source": "server"}
    assert p256_status([]) == "no_tls"
    assert p256_status([_chain([served])]) == "ca_served"
    assert p256_status([_chain([ok, root])]) == "ca_root"
    assert p256_status([_chain([served], anchored=False)]) == "private_ca"
    assert p256_status([_chain([ok], anchored=False)]) == "unknown"
    assert p256_status([_chain([ok], leaf_key=P256)]) == "leaf_only"
    assert p256_status([_chain([ok])]) == "clean"
    # one clean RSA variant does not hide an affected ECDSA variant
    assert p256_status([_chain([ok]), _chain([served])]) == "ca_served"


def test_findings():
    served = _chain([{"name": "I", "key": P256, "source": "server"}], leaf_key=P256)
    f = build_findings("ca_served", [served], ["TLS 1.0"], False, NOW)
    assert [x["severity"] for x in f] == ["high", "low", "medium", "info"]
    assert build_findings("clean", [_chain([])], [], True, NOW) == []
    expired = dict(_chain([]), not_after=NOW - timedelta(days=1))
    assert build_findings("clean", [expired], [], None, NOW)[0]["title"] == "Certificate expired"


def test_name_matches():
    assert name_matches("a.example.com", ["*.example.com"])
    assert not name_matches("a.b.example.com", ["*.example.com"])
    assert not name_matches("example.com", ["*.example.com"])


def test_parse_server_hello_retry_request():
    ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x11\xec"
    body = b"\x03\x03" + b"r" * 32 + b"\x00" + b"\x13\x01\x00" + len(ext).to_bytes(2, "big") + ext
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs
    assert parse_server_hello(rec) == {"version": 0x0304, "cipher": 0x1301, "group": 0x11EC}
    assert parse_server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None
    assert client_hello("example.com", 0x0304, [0x1301], [0x11EC])[0] == 0x16


def test_parse_s_client():
    out = ("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
           "Peer signature type: ECDSA\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
    r = parse_s_client(out)
    assert r["version"] == "TLSv1.3" and r["sig_type"] == "ECDSA" and len(r["pems"]) == 1
    assert parse_s_client("connect: refused") is None
