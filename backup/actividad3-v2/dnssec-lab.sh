#!/usr/bin/env bash
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CTRL="$LAB/.control"
PCAP="$LAB/captures/dnssec-lab.pcap"
SEC=172.40.0.100
PLAIN=172.40.0.101

usage() {
    cat <<EOF
Uso: $0 <comando>

  sign             Genera llaves, firma las zonas y crea el trust anchor
  start            Firma (si hace falta) y levanta el laboratorio
  stop             Detiene el laboratorio
  status           Muestra el estado de los procesos
  test             Consultas de verificacion DNSSEC (ambos recursivos)
  tamper           Prueba de manipulacion: el validador debe dar SERVFAIL
  capture          Reinicia, captura trafico DNS y genera la traza pcap
  analyze [traza]  Analiza una traza pcap (por defecto captures/dnssec-lab.pcap)
  dig <args>       dig contra el recursivo validador, ej: $0 dig www.beta.signed A
  digsec <args>    dig contra el recursivo validador ($SEC)
  digplain <args>  dig contra el recursivo sin validacion ($PLAIN)
  exec <comando>   Ejecuta un comando dentro del espacio de red del laboratorio
  logs [servidor]  Logs (root|signed|beta|gamma|recursive-secure|recursive-insecure)
EOF
}

is_running() {
    [[ -f "$CTRL/ready" ]] && [[ -f "$LAB/.lab.pid" ]] &&
        kill -0 "$(cat "$LAB/.lab.pid")" 2>/dev/null
}

send() {
    local cmd="$1"
    if ! is_running; then
        echo "El laboratorio no esta corriendo. Use: $0 start" >&2
        exit 1
    fi

    rm -f "$CTRL/out"
    printf '%s' "$cmd" >"$CTRL/cmd.tmp"
    mv "$CTRL/cmd.tmp" "$CTRL/cmd"

    for _ in $(seq 1 900); do
        if [[ -f "$CTRL/out" ]]; then
            cat "$CTRL/out"
            rm -f "$CTRL/out"
            return 0
        fi
        sleep 0.1
    done

    echo "Timeout esperando la respuesta del laboratorio" >&2
    exit 1
}

needs_signing() {
    [[ ! -f "$LAB/root/zones/db.root.signed" ]] ||
    [[ ! -f "$LAB/signed/zones/db.signed.signed" ]] ||
    [[ ! -f "$LAB/beta/zones/db.beta.signed" ]] ||
    [[ ! -f "$LAB/recursive-secure/trust-anchors.conf" ]]
}

start_lab() {
    if is_running; then
        echo "El laboratorio ya esta corriendo."
        return 0
    fi

    if needs_signing; then
        echo "Faltan zonas firmadas; ejecutando firma..."
        "$LAB/bin/sign-zones.sh"
        echo
    fi

    rm -rf "$CTRL"
    mkdir -p "$CTRL"

    nohup unshare -Urn --fork bash "$LAB/bin/lab-ns.sh" "$LAB" \
        >"$LAB/lab.log" 2>&1 &
    echo $! >"$LAB/.lab.pid"

    for _ in $(seq 1 150); do
        if [[ -f "$CTRL/ready" ]]; then
            echo "Laboratorio levantado."
            return 0
        fi
        if ! kill -0 "$(cat "$LAB/.lab.pid")" 2>/dev/null; then
            echo "Fallo el arranque del laboratorio:" >&2
            cat "$LAB/lab.log" >&2
            return 1
        fi
        sleep 0.2
    done

    echo "Timeout esperando el arranque del laboratorio:" >&2
    cat "$LAB/lab.log" >&2
    return 1
}

stop_lab() {
    if [[ -f "$CTRL/ready" ]]; then
        touch "$CTRL/stop"
        for _ in $(seq 1 50); do
            [[ -f "$CTRL/ready" ]] || break
            sleep 0.1
        done
    fi
    if [[ -f "$LAB/.lab.pid" ]]; then
        kill "$(cat "$LAB/.lab.pid")" 2>/dev/null || true
        rm -f "$LAB/.lab.pid"
    fi
    echo "Laboratorio detenido."
}

do_sign() {
    "$LAB/bin/sign-zones.sh"
    if is_running; then
        echo
        echo "El laboratorio estaba corriendo: reiniciando para servir las zonas nuevas."
        stop_lab >/dev/null
        start_lab
    fi
}

do_test() {
    send '
echo "################ RAIZ FIRMADA ################"
echo "== DNSKEY de la raiz (.): flags, algoritmo, RRSIG =="
dig +time=2 +tries=1 @172.40.0.10 . DNSKEY +dnssec +noall +answer
echo
echo "== DS de signed. publicado en la raiz =="
dig +time=2 +tries=1 @172.40.0.10 signed. DS +short
echo
echo "################ TLD SIGNED ################"
echo "== DNSKEY de signed. (firmado, NSEC3) =="
dig +time=2 +tries=1 @172.40.0.20 signed. DNSKEY +dnssec +noall +answer
echo
echo "== DS de beta.signed. publicado en signed. =="
dig +time=2 +tries=1 @172.40.0.20 beta.signed. DS +short
echo
echo "== gamma.signed. NO tiene DS (delegacion insegura) =="
dig +time=2 +tries=1 @172.40.0.20 gamma.signed. DS +dnssec +noall +answer +authority
echo
echo "################ AUTORITATIVOS ################"
printf "www.beta.signed.  A -> "; dig +time=2 +tries=1 @172.40.0.30 www.beta.signed. A +short
printf "www.gamma.signed. A -> "; dig +time=2 +tries=1 @172.40.0.40 www.gamma.signed. A +short
echo
echo "################ RECURSIVO VALIDADOR (172.40.0.100) ################"
echo "== www.beta.signed. (firmado: se espera flags ... ad y RRSIG) =="
dig +time=3 +tries=1 @172.40.0.100 www.beta.signed. A +dnssec
echo
echo "== www.gamma.signed. (delegacion insegura: se espera ad=0) =="
dig +time=3 +tries=1 @172.40.0.100 www.gamma.signed. A +dnssec
echo
echo "== noexiste.beta.signed. (NXDOMAIN con prueba NSEC3) =="
dig +time=3 +tries=1 @172.40.0.100 noexiste.beta.signed. A +dnssec
echo
echo "################ RECURSIVO SIN VALIDACION (172.40.0.101) ################"
echo "== www.beta.signed. (sin AD; no valida firmas) =="
dig +time=3 +tries=1 @172.40.0.101 www.beta.signed. A +dnssec
echo
echo "== www.gamma.signed. =="
dig +time=3 +tries=1 @172.40.0.101 www.gamma.signed. A +dnssec
'
}

do_tamper() {
    local f="$LAB/beta/zones/db.beta.signed"
    if [[ ! -f "$f" ]]; then
        echo "Falta $f; ejecute: $0 sign" >&2
        exit 1
    fi

    stop_lab >/dev/null
    cp -a "$f" "$f.orig"

    # Se altera el A de www.beta.signed SIN volver a firmar: la RRSIG queda vieja.
    sed -i -E 's|^www\.beta\.signed\..*172\.40\.0\.30$|www.beta.signed. 86400 IN A 172.40.0.99|' "$f"
    echo "Registro A alterado (la firma ya no corresponde):"
    grep -E '^www\.beta\.signed\..*IN A' "$f"
    echo

    start_lab >/dev/null
    send '
echo "== www.beta.signed. por el recursivo VALIDADOR (datos manipulados) =="
dig +time=3 +tries=1 @172.40.0.100 www.beta.signed. A +dnssec +noall +comments +answer
echo
echo "== www.beta.signed. por el recursivo SIN validacion (datos manipulados) =="
dig +time=3 +tries=1 @172.40.0.101 www.beta.signed. A +dnssec +noall +comments +answer
'

    mv -f "$f.orig" "$f"
    echo
    echo "Zona original restaurada; reiniciando el laboratorio."
    stop_lab >/dev/null
    start_lab >/dev/null
    echo "Listo: laboratorio arriba con la zona correcta."
}

case "${1:-}" in
    sign)
        do_sign
        ;;
    tamper)
        do_tamper
        ;;
    start)
        start_lab
        do_test
        ;;
    stop)
        stop_lab
        ;;
    status)
        if is_running; then
            echo "Laboratorio activo (red aislada sin privilegios)."
            send 'ps -o pid,comm,args -C named'
        else
            echo "Laboratorio detenido."
        fi
        ;;
    test)
        do_test
        ;;
    capture)
        stop_lab >/dev/null
        start_lab
        send "bash \"$LAB/bin/capture-run.sh\" \"$LAB\""
        ;;
    analyze)
        traza="${2:-$PCAP}"
        if [[ ! -f "$traza" ]]; then
            echo "No existe la traza: $traza" >&2
            exit 1
        fi
        python3 "$LAB/bin/dns_analyze.py" "$traza"
        ;;
    dig)
        shift
        args="$*"
        if [[ "$args" != *"@"* ]]; then
            args="@$SEC $args"
        fi
        send "dig $args"
        ;;
    digsec)
        shift
        send "dig @$SEC $*"
        ;;
    digplain)
        shift
        send "dig @$PLAIN $*"
        ;;
    exec)
        shift
        send "$*"
        ;;
    logs)
        server="${2:-}"
        if [[ -n "$server" ]]; then
            cat "$LAB/$server/named.log"
        else
            for server in root signed beta gamma recursive-secure recursive-insecure; do
                echo "===== $server ====="
                tail -n 15 "$LAB/$server/named.log" 2>/dev/null || true
            done
        fi
        ;;
    *)
        usage
        exit 1
        ;;
esac
