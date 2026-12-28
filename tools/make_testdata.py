#!/usr/bin/env python3
"""Writes tests/data/ from three public test suites, downloaded beforehand:

  x509-limbo   https://github.com/C2SP/x509-limbo (limbo.json)
  Wycheproof   https://github.com/C2SP/wycheproof (testvectors_v1/*.json)
  NIST PKITS   https://csrc.nist.gov/projects/pki-testing (PKITS_data.zip, unpacked)

  python3 -I tools/make_testdata.py limbo.json wycheproof_dir pkits_certs_dir
"""
import base64
import datetime
import json
import os
import sys

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests/data")


def der_of(pem):
    return "".join(l for l in pem.strip().split("\n") if not l.startswith("-----"))


class Certs:
    """Each certificate once, on a line of its own; cases name its position."""

    def __init__(self):
        self.lines, self.at = [], {}

    def add(self, b64):
        if b64 not in self.at:
            self.at[b64] = len(self.lines)
            self.lines.append("cert " + b64)
        return str(self.at[b64])


def limbo(path):
    certs, cases, kept = Certs(), [], 0
    for n, t in enumerate(json.load(open(path))["testcases"]):
        # Left out: revocation lists and ML-DSA (not in this package), real
        # companies' certificates, and all but one in 80 of the 9572
        # generated name-constraint cases ("bettertls").
        kind = t["id"].split("::")[0]
        if "has-crl" in t["features"] or "::crl::" in t["id"] or kind in ("online", "rfc9881"):
            continue
        if kind == "bettertls" and n % 80:
            continue
        at = 0
        if t["validation_time"]:
            at = int(datetime.datetime.fromisoformat(t["validation_time"].replace("Z", "+00:00")).timestamp())
        usage = "client" if t["validation_kind"] == "CLIENT" else "server"
        name = t["expected_peer_name"]["value"] if t["expected_peer_name"] else ""
        depth = -1 if t["max_chain_depth"] is None else t["max_chain_depth"]
        cases.append("|".join([
            "case " + t["id"], str(at), usage, name, str(depth),
            "ok" if t["expected_result"] == "SUCCESS" else "refused",
            certs.add(der_of(t["peer_certificate"])),
            " ".join(certs.add(der_of(c)) for c in t["trusted_certs"]),
            " ".join(certs.add(der_of(c)) for c in t["untrusted_intermediates"]),
        ]))
    with open(os.path.join(OUT, "limbo.txt"), "w") as f:
        f.write("\n".join(certs.lines + cases) + "\n")
    print(len(cases), "limbo cases,", len(certs.lines), "certificates")


def wycheproof(folder):
    for source, name in [
        ("ecdsa_secp256r1_sha256_test", "ecdsa"),
        ("ed25519_test", "ed25519"),
        ("rsa_signature_2048_sha256_test", "rsa"),
    ]:
        lines = []
        for g in json.load(open(os.path.join(folder, source + ".json")))["testGroups"]:
            lines.append("key " + g["publicKeyDer"])
            for t in g["tests"]:
                lines.append("|".join([str(t["tcId"]), t["result"], t["msg"], t["sig"], t["comment"]]))
        with open(os.path.join(OUT, "wycheproof_%s.txt" % name), "w") as f:
            f.write("\n".join(lines) + "\n")


# Tests of what this package leaves out: revocation (4.4, 4.7.4-5, 4.14,
# 4.15), certificate policies (4.8 to 4.12), DSA.
PKITS_OUT = ("Policy", "Policies", "Qualifier", "CRL", "DSA", "Revoked", "deltaCRL", "distributionPoint",
             "onlyContains", "onlySome", "LongSerial", "BasicSelfIssued", "SeparateCertificate", "SignFalseTest4",
             "SignFalseTest5", "cRL", "Mapping", "IDP", "AnyPolicy", "NegativeSerial")


def pkits(folder):
    ca, ee = [], []
    for f in sorted(os.listdir(folder)):
        if any(x in f for x in PKITS_OUT) and "keyUsage" not in f or "cRLSignFalse" in f:
            continue
        b = base64.b64encode(open(os.path.join(folder, f), "rb").read()).decode()
        name = f.replace(".crt", "")
        (ee if name.endswith("EE") else ca).append("%s %s" % (name, b))
    with open(os.path.join(OUT, "pkits.txt"), "w") as f:
        f.write("\n".join(ca + ee) + "\n")
    print(len(ee), "PKITS certificates to check,", len(ca), "authorities")


limbo(sys.argv[1])
wycheproof(sys.argv[2])
pkits(sys.argv[3])
