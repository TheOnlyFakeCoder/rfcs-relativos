#!/usr/bin/env bash
#
# Captura el trafico DNS generado al consultar AMBOS recursivos y resume
# las diferencias con tshark (Wireshark en modo consola).
#
set -euo pipefail

LAB="${1:?uso: capture-run.sh <ruta-del-laboratorio>}"
OUT="$LAB/captures/dnssec-lab.pcap"
SEC=172.40.0.100
PLAIN=172.40.0.101

mkdir -p "$LAB/captures"
rm -f "$OUT"

python3 "$LAB/bin/dns_capture.py" "$OUT" lo &
CAP="$!"
sleep 0.7

consultar() {
    local ip="$1"; shift
    echo ">> dig @$ip $*"
    dig +time=2 +tries=1 +noall +comments +answer +dnssec @"$ip" "$@" || true
    sleep 0.2
}

for ip in "$SEC" "$PLAIN"; do
    echo
    echo "########## RESOLUTIVO $ip ##########"
    consultar "$ip" . DNSKEY
    consultar "$ip" signed. DNSKEY
    consultar "$ip" test. DNSKEY
    consultar "$ip" signed. DS
    consultar "$ip" test. DS
    consultar "$ip" unsigned. DS
    consultar "$ip" beta.signed. DNSKEY
    consultar "$ip" delta.signed. DNSKEY
    consultar "$ip" epsilon.signed. DNSKEY
    consultar "$ip" www.beta.signed. A
    consultar "$ip" www.delta.signed. A
    consultar "$ip" www.epsilon.signed. A
    consultar "$ip" www.gamma.signed. A
    consultar "$ip" www.zeta.signed. A
    consultar "$ip" www.alpha.unsigned. A
    consultar "$ip" www.expired.test. A
    consultar "$ip" www.badalg.test. A
    consultar "$ip" www.nodds.test. A
    consultar "$ip" noexiste.delta.signed. A
    consultar "$ip" noexiste.epsilon.signed. A
done

sleep 0.5
kill -INT "$CAP" 2>/dev/null || true
wait "$CAP" || true

echo
echo "================ RESPUESTAS DE LOS RECURSIVOS AL CLIENTE (tshark) ================"
echo
printf '%-12s %-26s %-6s %-4s %-8s %s\n' "RECURSIVO" "CONSULTA" "RCODE" "AD" "ANSWERS" "TIPOS"
tshark -r "$OUT" -Y "dns.flags.response==1 && (ip.src==$SEC || ip.src==$PLAIN)" -T fields \
    -e ip.src -e dns.qry.name -e dns.flags.rcode \
    -e dns.flags.authenticated -e dns.count.answers -e dns.resp.type 2>/dev/null |
while IFS=$'\t' read -r src nombre rcode ad answers tipos; do
    [[ -z "$src" ]] && continue
    case "$ad" in True) ad=1 ;; *) ad=0 ;; esac
    printf '%-12s %-26s %-6s %-4s %-8s %s\n' \
        "$src" "$nombre" "$rcode" "$ad" "${answers:-0}" "$tipos"
done

echo
echo "================ CONTEO DE VALIDACION ================"
for ip in "$SEC" "$PLAIN"; do
    rrsig=$(tshark -r "$OUT" -Y "dns.flags.response==1 && ip.src==$ip && dns.resp.type==46" 2>/dev/null | wc -l)
    ad=$(tshark -r "$OUT" -Y "dns.flags.response==1 && ip.src==$ip && dns.flags.authenticated==1" 2>/dev/null | wc -l)
    echo "Resolutivo $ip -> respuestas con RRSIG: $rrsig | respuestas con AD=1 (validadas): $ad"
done

echo
echo "Traza completa guardada en: $OUT"
echo "Abrir en Wireshark:  wireshark \"$OUT\""
echo "Filtro sugerido:     dns.flags.response==1 && (dns.flags.ad==1 || dns.resp.type==46)"
