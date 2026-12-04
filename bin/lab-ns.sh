#!/usr/bin/env bash
set -euo pipefail

LAB="${1:?uso: lab-ns.sh <ruta-del-laboratorio>}"
CTRL="$LAB/.control"
MANIFEST="$LAB/lab.conf"

cd "$LAB"

SECURE_IP=172.40.0.100
INSECURE_IP=172.40.0.101

PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -f "$CTRL/ready"
}
trap cleanup EXIT INT TERM

ip link set lo up

# Direcciones loopback de todas las zonas del manifiesto + recursivos.
while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    ip addr add "$ip/32" dev lo 2>/dev/null || true
done <"$MANIFEST"
ip addr add "$SECURE_IP/32" dev lo 2>/dev/null || true
ip addr add "$INSECURE_IP/32" dev lo 2>/dev/null || true

start_server() {
    local name="$1"
    named -c "$LAB/$name/named.conf" -g >"$LAB/$name/named.log" 2>&1 &
    PIDS+=("$!")
}

while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    start_server "$name"
done <"$MANIFEST"
start_server recursive-secure
start_server recursive-insecure

ready=0
for _ in $(seq 1 200); do
    ok=1
    while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        if [[ -z "$(dig +time=1 +tries=1 @"$ip" "$zone" SOA +short 2>/dev/null)" ]]; then
            ok=0
            break
        fi
    done <"$MANIFEST"
    if [[ "$ok" -eq 1 ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$SECURE_IP chaos txt version.bind +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$INSECURE_IP chaos txt version.bind +short 2>/dev/null)" ]]; then
        ready=1
        break
    fi
    sleep 0.2
done

if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: el laboratorio no arranco correctamente" >&2
    while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        echo "----- $name -----" >&2
        tail -n 15 "$LAB/$name/named.log" >&2 2>/dev/null || true
    done <"$MANIFEST"
    for f in recursive-secure recursive-insecure; do
        echo "----- $f -----" >&2
        tail -n 15 "$LAB/$f/named.log" >&2 2>/dev/null || true
    done
    exit 1
fi

touch "$CTRL/ready"

while :; do
    if [[ -f "$CTRL/stop" ]]; then
        rm -f "$CTRL/stop"
        break
    fi

    if [[ -f "$CTRL/cmd" ]]; then
        mv "$CTRL/cmd" "$CTRL/cmd.run" 2>/dev/null || { sleep 0.1; continue; }
        bash -c "$(cat "$CTRL/cmd.run")" >"$CTRL/out.tmp" 2>&1 || true
        mv "$CTRL/out.tmp" "$CTRL/out"
        rm -f "$CTRL/cmd.run"
    fi

    sleep 0.1
done
