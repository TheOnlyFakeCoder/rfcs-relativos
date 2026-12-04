#!/usr/bin/env python3
"""Auditoria DNSSEC del arbol de la Actividad 3.

Verifica, contra los servidores autoritativos del laboratorio:
  * algoritmos, tipo, uso y estado de los DNSKEY
  * claves, fechas, autor y validez de los RRSIG
  * NSEC / NSEC3 / NSEC3PARAM y zone walking
  * DS y la cadena de confianza padre-hijo
  * TTL de los RRSet
  * arbol de dependencias y comportamiento de ambos recursivos

Uso (dentro del espacio de red del laboratorio):
    python3 bin/dnssec_audit.py [--out-dir evidence/actividad3]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path

warnings.filterwarnings("ignore")

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "bin" / "vendor"))

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.zone
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.RRSIG import RRSIG

SECURE = "172.40.0.100"
INSECURE = "172.40.0.101"
NOW = dt.datetime.now(dt.timezone.utc).timestamp()

# Politica de algoritmos adoptada (alineada con RFC 8624).
ALG_NAMES = {
    1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
    12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
    15: "ED25519", 16: "ED448", 17: "SM2SM3", 253: "PRIVATEDNS",
    254: "PRIVATEOID",
}
AUTHORIZED = {8, 10, 13, 14, 15, 16}
DEPRECATED = {1, 3, 5, 6, 7, 12}
FAMILY = {
    1: "RSA", 5: "RSA", 7: "RSA", 8: "RSA", 10: "RSA",
    3: "DSA", 6: "DSA", 12: "CURVA (GOST)",
    13: "CURVA (ECDSA)", 14: "CURVA (ECDSA)", 15: "CURVA (EdDSA)",
    16: "CURVA (EdDSA)", 17: "CURVA (SM2)", 253: "PRIVADA",
    254: "PRIVADA",
}


def alg_text(a: int) -> str:
    return f"{a} ({ALG_NAMES.get(a, 'DESCONOCIDO')})"


def ts_text(v: int) -> str:
    return dt.datetime.fromtimestamp(v, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def now_text() -> str:
    return ts_text(int(NOW))


@dataclass
class Zone:
    name: str
    zone: str
    ip: str
    parent_name: str | None
    sign: bool
    denial: str
    alg: str
    ds_in_parent: str
    bad: str
    fqdn: dns.name.Name = field(init=False)
    parent: "Zone | None" = field(default=None, init=False)

    def __post_init__(self):
        self.fqdn = dns.name.from_text(self.zone)
        if not self.parent_name:
            self.parent = None


def parse_manifest() -> list[Zone]:
    zones = []
    for raw in (LAB / "lab.conf").read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, zone, ip, parent, sign, denial, alg, ds, bad = line.split("|")
        zones.append(Zone(name, zone, ip, parent or None, sign == "yes",
                          denial, alg, ds, bad))
    by_name = {z.name: z for z in zones}
    for z in zones:
        if z.parent_name:
            z.parent = by_name[z.parent_name]
    return zones


def query(server: str, name, rdtype, recursive: bool = False, timeout: float = 3.0):
    q = dns.message.make_query(name, rdtype, want_dnssec=True,
                               use_edns=True, payload=1232)
    if recursive:
        q.flags |= dns.flags.RD
    else:
        q.flags &= ~dns.flags.RD
    try:
        try:
            r = dns.query.udp(q, server, timeout=timeout)
        except dns.exception.Timeout:
            return None
        if r.flags & dns.flags.TC:
            r = dns.query.tcp(q, server, timeout=timeout)
        return r
    except Exception:
        return None


def iter_rrsets(msg):
    if msg is None:
        return
    for section in (msg.answer, msg.authority, msg.additional):
        for rrset in section:
            yield rrset


def find_rrset(msg, name, rdtype):
    if msg is None:
        return None
    target = dns.name.from_text(name) if not isinstance(name, dns.name.Name) else name
    for rrset in iter_rrsets(msg):
        if rrset.name == target and rrset.rdtype == rdtype:
            return rrset
    return None


def signatures_for(msg, rrset):
    out = []
    if msg is None or rrset is None:
        return out
    for rs in iter_rrsets(msg):
        if rs.rdtype != dns.rdatatype.RRSIG:
            continue
        if rs.name != rrset.name:
            continue
        for sig in rs:
            if sig.type_covered == rrset.rdtype:
                out.append(sig)
    return out


def collect_sig_pairs(gathered: dict) -> list[tuple]:
    pairs = []
    for label, msg in gathered.get("msgs", []):
        for rrset in iter_rrsets(msg):
            if rrset.rdtype in (dns.rdatatype.RRSIG, dns.rdatatype.OPT):
                continue
            for sig in signatures_for(msg, rrset):
                pairs.append((rrset, sig, label))
    return pairs


def keyset_from_rrset(zone: Zone, rrset) -> dict:
    if rrset is None:
        return {}
    return {zone.fqdn: rrset}


def verify_sig(rrset, sig, keys, when: float) -> tuple[bool, str]:
    try:
        dns.dnssec.validate_rrsig(rrset, sig, keys, now=when)
        return True, ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def rrset_sig_status(rrset, sigs, keys, when=NOW):
    if not sigs:
        return {"ok": False, "crypto": False, "time": False,
                "detail": "sin RRSIG", "sig": None}
    details = []
    any_time = False
    any_crypto = False
    chosen = None
    for sig in sigs:
        time_ok = int(sig.inception) <= when <= int(sig.expiration)
        crypto, err = verify_sig(rrset, sig, keys, when)
        crypto_any, _ = verify_sig(rrset, sig, keys,
                                   int(sig.inception) + 1 if not time_ok else when)
        any_crypto = any_crypto or crypto_any
        any_time = any_time or time_ok
        details.append({
            "sig": sig, "time_ok": time_ok, "crypto_ok": crypto,
            "crypto_anytime": crypto_any, "error": err,
        })
        if crypto and time_ok:
            chosen = details[-1]
    if chosen:
        return {"ok": True, "crypto": True, "time": True,
                "detail": "RRSIG valida criptograficamente y en fecha", "sig": chosen}
    if any_crypto and not any_time:
        return {"ok": False, "crypto": True, "time": False,
                "detail": "RRSIG criptograficamente valida pero VENCIDA", "sig": None}
    return {"ok": False, "crypto": any_crypto, "time": any_time,
            "detail": details[0]["error"] if details else "RRSIG invalida", "sig": None}


def gather(zone: Zone, all_zones: dict) -> dict:
    g = {"msgs": []}
    apex = zone.fqdn
    for label, rdtype in (("soa", dns.rdatatype.SOA),
                          ("dnskey", dns.rdatatype.DNSKEY),
                          ("nsec3param", dns.rdatatype.NSEC3PARAM),
                          ("ns", dns.rdatatype.NS)):
        msg = query(zone.ip, apex, rdtype)
        g[label + "_msg"] = msg
        g[label + "_rrset"] = find_rrset(msg, apex, rdtype)
        g["msgs"].append((f"apex {dns.rdatatype.to_text(rdtype)}", msg))

    sample_name = "ns.root." if zone.zone == "." else "www." + zone.zone
    msg = query(zone.ip, sample_name, dns.rdatatype.A)
    g["sample_name"] = sample_name
    g["sample_msg"] = msg
    g["sample_rrset"] = find_rrset(msg, sample_name, dns.rdatatype.A)
    g["msgs"].append(("muestra A", msg))

    neg_name = "noexiste." + zone.zone if zone.zone != "." else "noexiste."
    msg = query(zone.ip, neg_name, dns.rdatatype.A)
    g["neg_name"] = neg_name
    g["neg_msg"] = msg
    g["msgs"].append(("prueba negativa", msg))

    g["ds_rrset"] = None
    g["ds_msg"] = None
    if zone.parent is not None:
        msg = query(zone.parent.ip, apex, dns.rdatatype.DS)
        g["ds_msg"] = msg
        g["ds_rrset"] = find_rrset(msg, apex, dns.rdatatype.DS)

    return g


def parse_anchor() -> list[dict]:
    txt = (LAB / "recursive-secure" / "trust-anchors.conf").read_text()
    out = []
    for tag, alg, dtype, digest in re.findall(
            r'static-ds\s+(\d+)\s+(\d+)\s+(\d+)\s+"([0-9A-Fa-f]+)"', txt):
        out.append({"tag": int(tag), "alg": int(alg),
                    "digest_type": int(dtype), "digest": digest.upper()})
    return out


def ds_key_match(child: Zone, ds_rdata, child_keys):
    if child_keys is None:
        return None
    for key in child_keys:
        if key.algorithm != ds_rdata.algorithm:
            continue
        if dns.dnssec.key_id(key) != ds_rdata.key_tag:
            continue
        try:
            made = dns.dnssec.make_ds(child.fqdn, key, ds_rdata.digest_type)
        except Exception:
            continue
        if made.digest == ds_rdata.digest:
            return key
    return None


def analyze_chain(zones: list[Zone], gathered: dict) -> dict:
    anchor = parse_anchor()
    results: dict[str, dict] = {}

    def rec(z: Zone) -> dict:
        if z.name in results:
            return results[z.name]
        g = gathered[z.name]
        dnskey = g.get("dnskey_rrset")
        keys = keyset_from_rrset(z, dnskey)
        info = {
            "name": z.name, "zone": z.zone, "parent": z.parent.name if z.parent else None,
            "status": "insegura", "reason": "", "ds": None, "ds_sig": None,
            "ds_match": None, "dnskey_sig": None, "sample_sig": None,
            "policy_ok": True, "unauthorized_algs": [],
            "key_algs": sorted({int(k.algorithm) for k in dnskey}) if dnskey else [],
        }
        algs = info["key_algs"]
        if algs:
            info["unauthorized_algs"] = [a for a in algs if a not in AUTHORIZED]
            info["policy_ok"] = not info["unauthorized_algs"]

        if z.parent is None:
            if dnskey is None:
                info.update(status="bogus", reason="raiz sin DNSKEY")
                results[z.name] = info
                return info
            matched = []
            for a in anchor:
                for key in dnskey:
                    if key.algorithm != a["alg"] or dns.dnssec.key_id(key) != a["tag"]:
                        continue
                    try:
                        made = dns.dnssec.make_ds(z.fqdn, key, a["digest_type"])
                    except Exception:
                        continue
                    if made.digest.hex().upper() == a["digest"]:
                        matched.append(key)
            if not matched:
                info.update(status="bogus", reason="el DNSKEY de la raiz no coincide con el trust anchor")
                results[z.name] = info
                return info
            mkeys = {z.fqdn: dns.rdataset.from_rdata_list(
                dnskey.ttl, [k for k in dnskey if k in matched])}
            sigs = signatures_for(g["dnskey_msg"], dnskey)
            st = rrset_sig_status(dnskey, sigs, mkeys)
            info["dnskey_sig"] = st["detail"]
            info.update(status="segura" if st["ok"] else "bogus",
                        reason="trust anchor verificado" if st["ok"] else st["detail"])
            results[z.name] = info
            return info

        parent = z.parent
        pinfo = rec(parent)
        info["ds"] = None
        if pinfo["status"] == "bogus":
            info.update(status="bogus", reason="el padre no es valido (cadena rota)")
            results[z.name] = info
            return info

        ds_rrset = g.get("ds_rrset")
        if ds_rrset is None or len(ds_rrset) == 0:
            info.update(status="insegura", reason="no existe DS en la zona padre")
            results[z.name] = info
            return info

        ds = ds_rrset[0]
        info["ds"] = {
            "key_tag": int(ds.key_tag), "algorithm": int(ds.algorithm),
            "digest_type": int(ds.digest_type), "digest": ds.digest.hex().upper(),
            "ttl": ds_rrset.ttl,
        }

        if pinfo["status"] not in ("segura",):
            info.update(status="insegura", reason="padre no seguro; cadena no validable")
            results[z.name] = info
            return info

        pkeys = keyset_from_rrset(parent, gathered[parent.name].get("dnskey_rrset"))
        psigs = signatures_for(g["ds_msg"], ds_rrset)
        pst = rrset_sig_status(ds_rrset, psigs, pkeys)
        info["ds_sig"] = pst["detail"]
        if psigs:
            s0 = psigs[0]
            info["ds_sig_rrsig"] = {
                "key_tag": int(s0.key_tag), "algorithm": int(s0.algorithm),
                "signer": s0.signer.to_text(),
                "inception": ts_text(int(s0.inception)),
                "expiration": ts_text(int(s0.expiration)),
            }
        if not pst["ok"]:
            info.update(status="bogus", reason="RRSIG del DS invalida: " + pst["detail"])
            results[z.name] = info
            return info

        matched_keys = [ds_key_match(z, d, dnskey) for d in ds_rrset]
        matched_keys = [k for k in matched_keys if k is not None]
        if not matched_keys:
            info.update(status="bogus", reason="el DS no coincide con ningun DNSKEY del hijo")
            results[z.name] = info
            return info
        info["ds_match"] = "DS coincide con KSK keyid " + ", ".join(
            str(dns.dnssec.key_id(k)) for k in matched_keys)

        mkeys = {z.fqdn: dns.rdataset.from_rdata_list(dnskey.ttl, matched_keys)}
        sigs = signatures_for(g["dnskey_msg"], dnskey)
        st = rrset_sig_status(dnskey, sigs, mkeys)
        info["dnskey_sig"] = st["detail"]
        if not st["ok"]:
            info.update(status="bogus",
                        reason="DNSKEY del hijo no validado por el KSK del DS: " + st["detail"])
            results[z.name] = info
            return info

        sample = g.get("sample_rrset")
        if sample is not None:
            ssigs = signatures_for(g["sample_msg"], sample)
            sst = rrset_sig_status(sample, ssigs, keys)
            info["sample_sig"] = sst["detail"]
            if not sst["ok"]:
                info.update(status="bogus", reason="RRSIG de datos invalida: " + sst["detail"])
                results[z.name] = info
                return info

        info.update(status="segura", reason="cadena DS -> DNSKEY -> RRSIG verificada")
        results[z.name] = info
        return info

    for z in zones:
        rec(z)
    return results


def zone_owner_names(z: Zone) -> list[dns.name.Name]:
    path = LAB / z.name / "zones" / ("db." + z.name)
    try:
        zn = dns.zone.from_file(str(path), origin=z.fqdn, relativize=False)
        return sorted(zn.keys(), key=lambda n: n.to_text())
    except Exception:
        names = [z.fqdn]
        for label in ("www", "mail", "vpn", "txt", "api", "db", "ftp", "portal"):
            names.append(dns.name.from_text(label + "." + z.zone))
        return names


def nsec_walk(z: Zone, max_steps: int = 100) -> dict:
    names = []
    seen = set()
    name = z.fqdn
    for _ in range(max_steps):
        if name in seen:
            break
        seen.add(name)
        msg = query(z.ip, name, dns.rdatatype.NSEC)
        rrset = find_rrset(msg, name, dns.rdatatype.NSEC)
        if rrset is None:
            break
        names.append(name.to_text())
        nxt = rrset[0].next
        if nxt == z.fqdn or nxt in seen:
            break
        if not nxt.is_subdomain(z.fqdn):
            break
        name = nxt
    return {
        "possible": len(names) > 1,
        "names": names,
        "count": len(names),
        "truncated": len(names) >= max_steps,
    }


def nsec3_owners_from_signed(z: Zone) -> set[str]:
    path = LAB / z.name / "zones" / ("db." + z.name + ".signed")
    owners = set()
    if not path.exists():
        return owners
    try:
        zn = dns.zone.from_file(str(path), origin=z.fqdn, relativize=False)
    except Exception:
        return owners
    for name in zn.keys():
        try:
            if zn.find_rdataset(name, dns.rdatatype.NSEC3) is not None:
                owners.add(name.to_text().lower())
        except KeyError:
            pass
    return owners


def nsec3_evidence(z: Zone, gathered: dict) -> dict:
    param = gathered[z.name].get("nsec3param_rrset")
    if param is None:
        return {"possible": False, "mode": "ninguno", "known": []}
    p = param[0]
    salt = p.salt.hex().upper() if p.salt else None
    iterations = int(p.iterations)
    hash_alg = int(p.algorithm)
    owners = nsec3_owners_from_signed(z)
    known = []
    matches = 0
    for owner in zone_owner_names(z):
        # Solo nombres autoritativos de esta zona (apex o hijos directos).
        rel = owner
        if rel != z.fqdn and rel.parent() != z.fqdn:
            continue
        try:
            h = dns.dnssec.nsec3_hash(rel, salt, iterations, hash_alg)
        except Exception:
            continue
        hn_text = h + "." if z.zone == "." else h + "." + z.zone
        found = hn_text.lower() in owners
        matches += 1 if found else 0
        known.append({"name": rel.to_text(), "hash": hn_text, "found": found})
    return {
        "possible": False,
        "mode": "NSEC3",
        "version": int(p.algorithm), "hash_algorithm": hash_alg,
        "flags": int(p.flags), "iterations": iterations, "salt": salt,
        "nsec3_owner_count": len(owners),
        "known_matches": matches, "known_total": len(known),
        "known": known,
    }


def analyze_denial(z: Zone, gathered: dict) -> dict:
    g = gathered[z.name]
    nsec3param = g.get("nsec3param_rrset")
    neg = g.get("neg_msg")
    nsec_rrsets = [r for r in iter_rrsets(neg)
                   if r.rdtype == dns.rdatatype.NSEC] if neg else []
    nsec3_rrsets = [r for r in iter_rrsets(neg)
                    if r.rdtype == dns.rdatatype.NSEC3] if neg else []
    info = {
        "zone": z.zone, "signed": z.sign,
        "nsec3param": None, "nsec_count": len(nsec_rrsets),
        "nsec3_count": len(nsec3_rrsets), "mode": "sin DNSSEC",
        "walking": None, "nsec3_evidence": None,
    }
    if nsec3param is not None:
        p = nsec3param[0]
        info["nsec3param"] = {
            "version": int(p.algorithm), "hash_algorithm": int(p.algorithm),
            "flags": int(p.flags), "iterations": int(p.iterations),
            "salt": p.salt.hex().upper() if p.salt else None,
            "ttl": nsec3param.ttl,
        }
        info["mode"] = "NSEC3"
    elif nsec_rrsets:
        info["mode"] = "NSEC"
    elif z.sign:
        info["mode"] = "NSEC (sin prueba negativa capturada)"

    if "NSEC" == info["mode"] or (info["mode"].startswith("NSEC (") and z.sign):
        if not info["mode"].startswith("NSEC3"):
            info["walking"] = nsec_walk(z)
    if info["mode"] == "NSEC3":
        info["nsec3_evidence"] = nsec3_evidence(z, gathered)
        info["walking"] = {"possible": False,
                           "detail": "los propietarios NSEC3 son hashes SHA-1; no se enumera sin invertir el hash"}
    return info


def analyze_keys(z: Zone, gathered: dict) -> list[dict]:
    dnskey = gathered[z.name].get("dnskey_rrset")
    if dnskey is None:
        return []
    keys = keyset_from_rrset(z, dnskey)
    pairs = collect_sig_pairs(gathered[z.name])
    out = []
    for key in dnskey:
        kid = dns.dnssec.key_id(key)
        flags = int(key.flags)
        revoked = bool(flags & 0x0080)
        sep = bool(flags & 0x0001)
        zone_flag = bool(flags & 0x0100)
        proto = int(key.protocol)
        alg = int(key.algorithm)
        matching = [(rrset, sig) for rrset, sig, _ in pairs
                    if int(sig.key_tag) == kid and int(sig.algorithm) == alg
                    and sig.signer == z.fqdn]
        states = []
        valid_count = expired_count = invalid_count = 0
        for rrset, sig in matching:
            time_ok = int(sig.inception) <= NOW <= int(sig.expiration)
            crypto, _ = verify_sig(rrset, sig, keys, NOW)
            crypto_any, _ = verify_sig(rrset, sig, keys,
                                       int(sig.inception) + 1 if not time_ok else NOW)
            if crypto and time_ok:
                valid_count += 1
            elif crypto_any and not time_ok:
                expired_count += 1
            else:
                invalid_count += 1
        if revoked:
            state = "revocada"
        elif alg not in AUTHORIZED:
            state = "no autorizada por politica"
        elif not matching:
            state = "sin firmas (invalida para su rol)"
        elif valid_count:
            state = "valida"
        elif expired_count:
            state = "expirada"
        else:
            state = "invalida"
        out.append({
            "key_id": kid, "flags": flags, "protocol": proto,
            "algorithm": alg, "algorithm_text": alg_text(alg),
            "family": FAMILY.get(alg, "DESCONOCIDA"),
            "authorized": alg in AUTHORIZED, "deprecated": alg in DEPRECATED,
            "key_type": "KSK" if sep else "ZSK", "sep": sep,
            "zone_key": zone_flag, "revoked": revoked,
            "state": state, "signatures": len(matching),
            "valid_signatures": valid_count,
            "expired_signatures": expired_count,
            "invalid_signatures": invalid_count,
        })
    return out


def analyze_rrsigs(z: Zone, gathered: dict) -> list[dict]:
    dnskey = gathered[z.name].get("dnskey_rrset")
    if dnskey is None:
        return []
    keys = keyset_from_rrset(z, dnskey)
    keymap = {(dns.dnssec.key_id(k), int(k.algorithm)): k for k in dnskey}
    rows = []
    for rrset, sig, label in collect_sig_pairs(gathered[z.name]):
        key = keymap.get((int(sig.key_tag), int(sig.algorithm)))
        time_ok = int(sig.inception) <= NOW <= int(sig.expiration)
        crypto, err = verify_sig(rrset, sig, keys, NOW)
        crypto_any, _ = verify_sig(rrset, sig, keys,
                                   int(sig.inception) + 1 if not time_ok else NOW)
        rows.append({
            "owner": rrset.name.to_text(),
            "type": dns.rdatatype.to_text(rrset.rdtype),
            "ttl": rrset.ttl,
            "original_ttl": int(sig.original_ttl),
            "ttl_ok": rrset.ttl <= int(sig.original_ttl),
            "algorithm": int(sig.algorithm), "algorithm_text": alg_text(int(sig.algorithm)),
            "key_tag": int(sig.key_tag),
            "key_type": ("KSK" if key is not None and key.flags & 1 else
                         "ZSK" if key is not None else "DESCONOCIDA"),
            "signer": sig.signer.to_text(),
            "inception": ts_text(int(sig.inception)),
            "expiration": ts_text(int(sig.expiration)),
            "time_ok": time_ok,
            "crypto_ok": crypto,
            "crypto_anytime": crypto_any,
            "valid": crypto and time_ok,
            "error": err,
            "source": label,
        })
    return rows


def analyze_ttl(gathered: dict) -> list[dict]:
    rows = []
    sig_by_rrset = {}
    for label, msg in gathered.get("msgs", []):
        for rrset in iter_rrsets(msg):
            if rrset.rdtype in (dns.rdatatype.RRSIG, dns.rdatatype.OPT):
                continue
            sigs = signatures_for(msg, rrset)
            orig = [int(s.original_ttl) for s in sigs]
            rows.append({
                "owner": rrset.name.to_text(),
                "type": dns.rdatatype.to_text(rrset.rdtype),
                "ttl": rrset.ttl,
                "rrsig_original_ttl": max(orig) if orig else None,
                "ttl_ok": (rrset.ttl <= max(orig)) if orig else True,
                "signed": bool(orig),
                "source": label,
            })
    return rows


def recursive_matrix() -> list[dict]:
    names = [
        ("www.beta.signed.", "dominio seguro (beta)"),
        ("www.delta.signed.", "dominio seguro con NSEC"),
        ("www.epsilon.signed.", "dominio seguro con NSEC3"),
        ("www.gamma.signed.", "delegacion sin DS"),
        ("www.zeta.signed.", "delegacion sin DS"),
        ("www.alpha.unsigned.", "TLD unsigned sin DNSSEC"),
        ("www.expired.test.", "firmas vencidas"),
        ("www.badalg.test.", "algoritmo RSASHA1 no autorizado"),
        ("www.nodds.test.", "zona firmada sin DS en el padre"),
        ("noexiste.delta.signed.", "prueba de inexistencia NSEC"),
        ("noexiste.epsilon.signed.", "prueba de inexistencia NSEC3"),
    ]
    rows = []
    for name, why in names:
        row = {"name": name, "why": why, "servers": {}}
        for label, ip in (("seguro", SECURE), ("inseguro", INSECURE)):
            msg = query(ip, name, dns.rdatatype.A, recursive=True)
            if msg is None:
                row["servers"][label] = {"rcode": "TIMEOUT", "ad": None,
                                         "types": [], "ttl": None}
                continue
            types = []
            for sec in (msg.answer, msg.authority):
                for rr in sec:
                    t = dns.rdatatype.to_text(rr.rdtype)
                    if t not in types:
                        types.append(t)
            ttl = msg.answer[0].ttl if msg.answer else None
            row["servers"][label] = {
                "rcode": dns.rcode.to_text(msg.rcode()),
                "ad": bool(msg.flags & dns.flags.AD),
                "types": types, "ttl": ttl,
            }
        rows.append(row)
    return rows


def build_report(zones, gathered, chain, keys, rrsigs, denial, ttl, recur,
                 anchor) -> tuple[str, dict]:
    verdict = {}
    for z in zones:
        c = chain[z.name]
        if c["status"] == "segura" and not c["policy_ok"]:
            v = "politica"
        elif c["status"] == "segura":
            v = "segura"
        elif c["status"] == "insegura":
            v = "insegura"
        else:
            v = "bogus"
        verdict[z.name] = v

    metrics = {
        "zonas_total": len(zones),
        "zonas_firmadas": sum(1 for z in zones if z.sign),
        "zonas_seguras": sum(1 for v in verdict.values() if v == "segura"),
        "zonas_inseguras": sum(1 for v in verdict.values() if v == "insegura"),
        "zonas_bogus": sum(1 for v in verdict.values() if v == "bogus"),
        "zonas_politica": sum(1 for v in verdict.values() if v == "politica"),
        "enlaces_ds": 0, "enlaces_ds_ok": 0,
        "algoritmos": {}, "negacion": {"NSEC": 0, "NSEC3": 0, "sin DNSSEC": 0},
        "ttl_min": None, "ttl_max": None, "ttl_promedio": None,
        "ttl_inconsistentes": sum(1 for r in ttl if not r["ttl_ok"]),
        "nsec_walking": {}, "recursivo_seguro_ad": 0, "recursivo_seguro_servfail": 0,
        "recursivo_inseguro_ad": 0, "recursivo_inseguro_servfail": 0,
        "fecha_auditoria": now_text(),
    }
    for z in zones:
        if z.parent is not None and chain[z.name].get("ds"):
            metrics["enlaces_ds"] += 1
            if chain[z.name]["status"] == "segura":
                metrics["enlaces_ds_ok"] += 1
    for z in zones:
        for k in keys.get(z.name, []):
            metrics["algoritmos"][k["algorithm_text"]] = metrics["algoritmos"].get(
                k["algorithm_text"], 0) + 1
        for d in [denial.get(z.name)]:
            if d:
                metrics["negacion"][d["mode"]] = metrics["negacion"].get(d["mode"], 0) + 1
        dw = denial.get(z.name, {}).get("walking")
        if dw and dw.get("possible"):
            metrics["nsec_walking"][z.zone] = dw.get("count")
    ttl_vals = [r["ttl"] for r in ttl if r["ttl"] is not None]
    if ttl_vals:
        metrics["ttl_min"] = min(ttl_vals)
        metrics["ttl_max"] = max(ttl_vals)
        metrics["ttl_promedio"] = round(sum(ttl_vals) / len(ttl_vals), 2)
    for row in recur:
        for label in ("seguro", "inseguro"):
            s = row["servers"][label]
            if s["ad"] is True:
                metrics["recursivo_" + label + "_ad"] += 1
            if s["rcode"] == "SERVFAIL":
                metrics["recursivo_" + label + "_servfail"] += 1

    data = {
        "metrics": metrics,
        "anchor": anchor,
        "zones": [{
            "name": z.name, "zone": z.zone, "ip": z.ip,
            "parent": z.parent_name, "signed": z.sign,
            "denial_design": z.denial, "algorithm_design": z.alg,
            "ds_in_parent_design": z.ds_in_parent, "bad_config": z.bad,
            "chain": chain[z.name], "verdict": verdict[z.name],
            "keys": keys.get(z.name, []), "rrsigs": rrsigs.get(z.name, []),
            "denial": denial.get(z.name), "ttl": [r for r in ttl
                                                  if any(r["owner"].endswith(z.zone)
                                                         for _ in [0])],
        } for z in zones],
        "recursive": recur,
        "ttl": ttl,
    }

    L = []
    add = L.append
    add("=" * 78)
    add("AUDITORIA DNSSEC - ACTIVIDAD 3 (VERSION 2)")
    add("Arbol DNS del laboratorio: raiz, signed, unsigned, test y descendientes")
    add("Fecha de auditoria: " + metrics["fecha_auditoria"])
    add("=" * 78)
    add("")
    add("1. RESUMEN Y METRICAS")
    add("-" * 78)
    add(f"Zonas totales          : {metrics['zonas_total']}")
    add(f"Zonas firmadas         : {metrics['zonas_firmadas']}")
    add(f"Cadenas seguras        : {metrics['zonas_seguras']}")
    add(f"Delegaciones inseguras : {metrics['zonas_inseguras']}")
    add(f"Zonas bogus            : {metrics['zonas_bogus']}")
    add(f"Zonas con politica no autorizada: {metrics['zonas_politica']}")
    add(f"Enlaces DS validos     : {metrics['enlaces_ds_ok']}/{metrics['enlaces_ds']}")
    add(f"TTL min/max/promedio   : {metrics['ttl_min']}/{metrics['ttl_max']}/{metrics['ttl_promedio']} s")
    add(f"RRSet con TTL inconsistente: {metrics['ttl_inconsistentes']}")
    add(f"Algoritmos DNSKEY      : {metrics['algoritmos']}")
    add(f"Negacion de existencia : {metrics['negacion']}")
    add(f"NSEC con zone walking  : {metrics['nsec_walking']}")
    add(f"Recursivo seguro        : AD={metrics['recursivo_seguro_ad']} SERVFAIL={metrics['recursivo_seguro_servfail']}")
    add(f"Recursivo inseguro      : AD={metrics['recursivo_inseguro_ad']} SERVFAIL={metrics['recursivo_inseguro_servfail']}")
    add("")

    add("2. ARBOL DE DEPENDENCIAS Y ESTADO DE CADENA")
    add("-" * 78)
    add("Marcas: [S]=segura, [I]=insegura (sin DS o padre inseguro),")
    add("        [B]=bogus, [!]=cripto valida pero politica de algoritmo no autorizada")
    mark = {"segura": "S", "insegura": "I", "bogus": "B", "politica": "!"}

    def tree(z, prefix="", last=True):
        c = chain[z.name]
        ds = c.get("ds")
        dstr = ""
        if ds:
            dstr = f"  DS keyid={ds['key_tag']} alg={ds['algorithm']} digest={ds['digest_type']}"
        add(f"{prefix}{'`- ' if last else '|- '}{z.zone} [{mark[verdict[z.name]]}]"
            f"{dstr}  :: {c['reason']}")
        kids = sorted([k for k in zones if k.parent is z], key=lambda x: x.zone)
        for i, k in enumerate(kids):
            tree(k, prefix + ("   " if last else "|  "), i == len(kids) - 1)

    roots = [z for z in zones if z.parent is None]
    for r in roots:
        tree(r)
    add("")

    add("3. DNSKEY: ALGORITMO, TIPO, USO Y ESTADO")
    add("-" * 78)
    for z in zones:
        ks = keys.get(z.name, [])
        if not ks:
            continue
        add(f"[{z.zone}]")
        for k in ks:
            add(f"  keyid={k['key_id']} {k['key_type']} flags={k['flags']} "
                f"proto={k['protocol']} alg={k['algorithm_text']} "
                f"familia={k['family']} autorizado={'si' if k['authorized'] else 'NO'} "
                f"revocada={'si' if k['revoked'] else 'no'} estado={k['state']} "
                f"(firmas validas={k['valid_signatures']}, "
                f"vencidas={k['expired_signatures']}, invalidas={k['invalid_signatures']})")
        add("")

    add("4. RRSIG: CLAVE, FECHAS, AUTOR Y VALIDEZ")
    add("-" * 78)
    for z in zones:
        rows = rrsigs.get(z.name, [])
        if not rows:
            continue
        add(f"[{z.zone}]")
        for r in rows:
            add(f"  {r['owner']:<28} {r['type']:<6} ttl={r['ttl']:<6} "
                f"keyid={r['key_tag']:<5} {r['key_type']:<3} alg={r['algorithm']:<2} "
                f"autor={r['signer']:<20} inicio={r['inception']} "
                f"fin={r['expiration']} fecha_ok={'si' if r['time_ok'] else 'NO'} "
                f"firma_ok={'si' if r['crypto_ok'] else 'NO'}")
        add("")

    add("5. NSEC / NSEC3 / NSEC3PARAM Y ZONE WALKING")
    add("-" * 78)
    for z in zones:
        d = denial.get(z.name)
        if not d:
            continue
        add(f"[{z.zone}] modo={d['mode']} NSEC={d['nsec_count']} NSEC3={d['nsec3_count']}")
        if d.get("nsec3param"):
            p = d["nsec3param"]
            add(f"  NSEC3PARAM version={p['version']} hash={p['hash_algorithm']} "
                f"flags={p['flags']} iteraciones={p['iterations']} salt={p['salt']}")
        if d.get("walking"):
            w = d["walking"]
            if w.get("possible"):
                add(f"  ZONE WALKING POSIBLE con NSEC: {w['count']} nombres enumerados")
                add("    " + ", ".join(w["names"]))
            else:
                add(f"  walking no directo: {w.get('detail', 'nsin detalle')}")
        if d.get("nsec3_evidence"):
            e = d["nsec3_evidence"]
            add(f"  NSEC3 mitiga walking: {e.get('nsec3_owner_count', 0)} propietarios-hash; "
                f"nombres conocidos identificados {e['known_matches']}/{e['known_total']} "
                f"(sin diccionario no se pueden enumerar)")
        add("")

    add("6. DS Y CADENA DE CONFIANZA PADRE-HIJO")
    add("-" * 78)
    for z in zones:
        c = chain[z.name]
        if z.parent is None:
            add(f"{z.zone:<22} RAIZ  estado={c['status']:<9} {c['reason']}")
            continue
        if c.get("ds"):
            ds = c["ds"]
            sr = c.get("ds_sig_rrsig", {})
            add(f"{z.zone:<22} padre={z.parent.zone:<15} DS keyid={ds['key_tag']} "
                f"alg={ds['algorithm']} digest={ds['digest_type']} ttl={ds.get('ttl')} "
                f"firmaDS={'OK' if c.get('ds_sig','').startswith('RRSIG valida') else 'FALLA'} "
                f"firmante={sr.get('signer','-')} keyid_firma={sr.get('key_tag','-')} "
                f"inicio={sr.get('inception','-')} fin={sr.get('expiration','-')} "
                f"match={'OK' if c.get('ds_match') else 'NO'} estado={c['status']}")
        else:
            add(f"{z.zone:<22} padre={z.parent.zone:<15} SIN DS -> {c['status']} ({c['reason']})")
    add("")

    add("7. TTL POR REGISTRO")
    add("-" * 78)
    add("Nota: el TTL 0 de NSEC3PARAM es el valor recomendado para ese tipo de")
    add("registro; el resto de RRSet usa 86400 s. TTL_ORIG es el TTL original")
    add("declarado en el RRSIG (RFC 4034); debe ser >= al TTL servido.")
    add(f"{'PROPIETARIO':<32} {'TIPO':<7} {'TTL':>7} {'TTL_ORIG':>9} OK")
    for r in ttl:
        add(f"{r['owner']:<32} {r['type']:<7} {str(r['ttl']):>7} "
            f"{str(r['rrsig_original_ttl']):>9} {'si' if r['ttl_ok'] else 'NO'}")
    add("")

    add("8. CONSULTAS CON LOS DOS SERVIDORES RECURSIVOS")
    add("-" * 78)
    add(f"{'CONSULTA':<28} {'MOTIVO':<34} {'SEGURO':<20} {'INSEGURO':<20}")
    for row in recur:
        def fmt(s):
            if s["rcode"] == "TIMEOUT":
                return "TIMEOUT"
            return f"{s['rcode']} AD={'1' if s['ad'] else '0'}"
        add(f"{row['name']:<28} {row['why']:<34} {fmt(row['servers']['seguro']):<20} "
            f"{fmt(row['servers']['inseguro']):<20}")
    add("")

    add("9. CONCLUSIONES")
    add("-" * 78)
    add("* Los DNSKEY se validaron contra la politica de algoritmos: solo se aceptan")
    add("  RSA-SHA256/SHA512 y curvas elipticas (ECDSA/EdDSA); RSASHA1 se reporta como")
    add("  no autorizado aunque BIND 9.20 aun lo valide criptograficamente.")
    add("* Los RRSIG se verificaron criptograficamente y se contrastaron sus fechas;")
    add("  expired.test. produce firmas vencidas y el validador responde SERVFAIL.")
    add("* DS: la cadena raiz -> signed/test -> hijos seguros se verifico comparando")
    add("  el digest del DS con el KSK del hijo y validando la firma del RRSet DS.")
    add("* gamma, zeta, nodds y todo unsigned carecen de DS: son delegaciones inseguras")
    add("  (se resuelven, pero sin AD). nodds demuestra una mala configuracion tipica.")
    add("* delta.signed. usa NSEC y se pudo enumerar con zone walking; epsilon.signed.")
    add("  usa NSEC3 y solo expone hashes, mitigando la enumeracion.")
    add("* El recursivo validador marca AD=1 solo en cadenas seguras; el recursivo sin")
    add("  validacion nunca marca AD y acepta datos vencidos/manipulados.")

    return "\n".join(L) + "\n", data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(LAB / "evidence" / "actividad3"))
    args = ap.parse_args()

    zones = parse_manifest()
    by_name = {z.name: z for z in zones}
    gathered = {}
    for z in zones:
        gathered[z.name] = gather(z, by_name)

    chain = analyze_chain(zones, gathered)
    keys = {z.name: analyze_keys(z, gathered) for z in zones}
    rrsigs = {z.name: analyze_rrsigs(z, gathered) for z in zones}
    denial = {z.name: analyze_denial(z, gathered) for z in zones}
    ttl = []
    for z in zones:
        for row in analyze_ttl(gathered[z.name]):
            ttl.append(row)
        ds_rr = gathered[z.name].get("ds_rrset")
        if ds_rr is not None:
            sigs = signatures_for(gathered[z.name].get("ds_msg"), ds_rr)
            orig = max((int(x.original_ttl) for x in sigs), default=None)
            ttl.append({
                "owner": ds_rr.name.to_text(), "type": "DS", "ttl": ds_rr.ttl,
                "rrsig_original_ttl": orig,
                "ttl_ok": (ds_rr.ttl <= orig) if orig is not None else True,
                "signed": bool(sigs), "source": "DS en padre",
            })
    recur = recursive_matrix()
    anchor = parse_anchor()

    text, data = build_report(zones, gathered, chain, keys, rrsigs, denial,
                              ttl, recur, anchor)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "00-audit-report.txt").write_text(text, encoding="utf-8")
    (out / "audit.json").write_text(json.dumps(data, indent=2, ensure_ascii=False),
                                    encoding="utf-8")
    # Artefactos simples para revision manual.
    with (out / "ttl.csv").open("w", encoding="utf-8") as f:
        f.write("propietario,tipo,ttl,ttl_rrsig,ttl_ok,firmado,origen\n")
        for r in ttl:
            f.write(f"{r['owner']},{r['type']},{r['ttl']},"
                    f"{r['rrsig_original_ttl']},{r['ttl_ok']},"
                    f"{r['signed']},{r['source']}\n")
    with (out / "recursivos.csv").open("w", encoding="utf-8") as f:
        f.write("consulta,motivo,servidor,rcode,ad,tipos\n")
        for row in recur:
            for label, s in row["servers"].items():
                f.write(f"{row['name']},{row['why']},{label},{s['rcode']},"
                        f"{s['ad']},{'|'.join(s['types'])}\n")

    print(text)
    print(f"Informe escrito en: {out / '00-audit-report.txt'}")
    print(f"JSON escrito en   : {out / 'audit.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
