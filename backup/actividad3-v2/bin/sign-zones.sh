#!/usr/bin/env bash
#
# Genera las llaves y firma las zonas DNSSEC del laboratorio.
#
# Decisiones (basadas en RFC 8624 y RFC 5155):
#   - Algoritmo de firma : ECDSAP256SHA256 (algoritmo 13, recomendado por RFC 8624)
#   - Negacion de existencia: NSEC3 con salt fijo (RFC 5155)
#
# Cadena de confianza:
#   raiz (.)  --DS-->  signed.  --DS-->  beta.signed.
#   gamma.signed. queda SIN DS a proposito => delegacion insegura.
#
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB"

ALG="ECDSAP256SHA256"
SALT="A1B2C3D4"
WORK="$LAB/.sign"

zone_of() {
    case "$1" in
        root)   echo "." ;;
        signed) echo "signed." ;;
        beta)   echo "beta.signed." ;;
    esac
}

keydir() { echo "$LAB/keys/$1"; }

ensure_keys() {
    local name="$1" dir zone
    dir="$(keydir "$name")"
    zone="$(zone_of "$name")"
    mkdir -p "$dir"
    if ! ls "$dir"/K*+013+*.key >/dev/null 2>&1; then
        echo "  generando KSK + ZSK para $zone ($ALG)"
        dnssec-keygen -K "$dir" -a "$ALG" -f KSK -n ZONE "$zone" >/dev/null
        dnssec-keygen -K "$dir" -a "$ALG" -n ZONE "$zone" >/dev/null
    else
        echo "  llaves existentes para $zone"
    fi
}

ksk_file() {
    grep -l 'DNSKEY 257' "$(keydir "$1")"/K*.key | head -n1
}

ds_for() {
    dnssec-dsfromkey -2 "$(ksk_file "$1")"
}

sign_zone() { # <nombre> <archivo-entrada> <archivo-salida>
    local name="$1" input="$2" output="$3"
    echo "  firmando $(zone_of "$name") con NSEC3 (salt $SALT)"
    dnssec-signzone -S -K "$(keydir "$name")" -3 "$SALT" \
        -o "$(zone_of "$name")" -f "$output" "$input" >/dev/null
    dnssec-verify -o "$(zone_of "$name")" "$output" \
        "$(keydir "$name")"/K*+013+*.key >/dev/null
    echo "  $(basename "$output"): firma verificada"
}

echo "== 1. Llaves =="
ensure_keys root
ensure_keys signed
ensure_keys beta

mkdir -p "$WORK"

echo "== 2. Firma de BETA =="
cp "$LAB/beta/zones/db.beta" "$WORK/db.beta"
sign_zone beta "$WORK/db.beta" "$LAB/beta/zones/db.beta.signed"

echo "== 3. Firma de SIGNED (insertando el DS de BETA) =="
cp "$LAB/signed/zones/db.signed" "$WORK/db.signed"
ds_for beta >>"$WORK/db.signed"
sign_zone signed "$WORK/db.signed" "$LAB/signed/zones/db.signed.signed"

echo "== 4. Firma de la RAIZ (insertando el DS de SIGNED) =="
cp "$LAB/root/zones/db.root" "$WORK/db.root"
ds_for signed >>"$WORK/db.root"
sign_zone root "$WORK/db.root" "$LAB/root/zones/db.root.signed"

echo "== 5. Trust anchor para el recursivo validador =="
read -r _owner _cls _typ keyid alg dtype digest <<<"$(ds_for root)"
mkdir -p "$LAB/recursive-secure"
cat >"$LAB/recursive-secure/trust-anchors.conf" <<EOF
trust-anchors {
    "." static-ds $keyid $alg $dtype "$digest";
};
EOF
cat "$LAB/recursive-secure/trust-anchors.conf"

echo "== 6. Respaldo del arbol original de la raiz (sin firmar) =="
mkdir -p "$LAB/backup/root-original"
cp -a "$LAB/root/zones/db.root" "$LAB/backup/root-original/db.root"
cp -a "$LAB/root/named.conf" "$LAB/backup/root-original/named.conf"
echo "  guardado en backup/root-original/"

echo
echo "Firma completa."
