#!/usr/bin/env bash
set -euo pipefail

LAB="${1:?uso: lab-ns.sh <ruta-del-laboratorio>}"
CTRL="$LAB/.control"

cd "$LAB"

ROOT_IP=172.40.0.10
SIGNED_IP=172.40.0.20
BETA_IP=172.40.0.30
GAMMA_IP=172.40.0.40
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
for ip in "$ROOT_IP" "$SIGNED_IP" "$BETA_IP" "$GAMMA_IP" "$SECURE_IP" "$INSECURE_IP"; do
    ip addr add "$ip/32" dev lo 2>/dev/null || true
done

start_server() {
    local name="$1"
    named -c "$LAB/$name/named.conf" -g >"$LAB/$name/named.log" 2>&1 &
    PIDS+=("$!")
}

start_server root
start_server signed
start_server beta
start_server gamma
start_server recursive-secure
start_server recursive-insecure

ready=0
for _ in $(seq 1 100); do
    if [[ -n "$(dig +time=1 +tries=1 @$ROOT_IP . SOA +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$SIGNED_IP signed. SOA +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$BETA_IP beta.signed. SOA +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$GAMMA_IP gamma.signed. SOA +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$SECURE_IP chaos txt version.bind +short 2>/dev/null)" ]] &&
       [[ -n "$(dig +time=1 +tries=1 @$INSECURE_IP chaos txt version.bind +short 2>/dev/null)" ]]; then
        ready=1
        break
    fi
    sleep 0.2
done

if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: el laboratorio no arranco correctamente" >&2
    for f in root signed beta gamma recursive-secure recursive-insecure; do
        echo "----- $f -----" >&2
        tail -n 20 "$LAB/$f/named.log" >&2 2>/dev/null || true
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
