#!/usr/bin/env bash
#
# Firma las zonas DNSSEC del arbol de la Actividad 3 v2.
#
# Cadena de confianza resultante:
#   .  --DS-->  signed.   --DS--> beta.signed., delta.signed., epsilon.signed.
#   .  --DS-->  test.     --DS--> expired.test., badalg.test.
#   unsigned. y los hijos sin DS (gamma, zeta, nodds) son delegaciones inseguras.
#
# Negacion de existencia: NSEC3 con salt por zona, salvo delta.signed. y
# badalg.test. que usan NSEC (para demostrar zone walking).
#
# Mala configuracion intencional en test. (columna mal_config del manifiesto):
#   expired : firmas vencidas
#   future  : firmas con intervalo de validez futuro
#   alg     : algoritmo RSASHA1 (no autorizado por RFC 8624)
#   nods    : zona firmada pero SIN DS en el padre (delegacion insegura)
#   badds   : DS en el padre que no coincide con el DNSKEY del hijo
#   tamper  : registro alterado despues de firmar (RRSIG invalida)
#
set -euo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB"
MANIFEST="$LAB/lab.conf"
WORK="$LAB/.sign"
mkdir -p "$WORK"

alg_num() {
    case "$1" in
        RSASHA1) echo 5 ;;
        RSASHA256) echo 8 ;;
        RSASHA512) echo 10 ;;
        ECDSAP256SHA256) echo 13 ;;
        ECDSAP384SHA384) echo 14 ;;
        ED25519) echo 15 ;;
        ED448) echo 16 ;;
        *) echo 0 ;;
    esac
}

keydir() { echo "$LAB/keys/$1"; }

keys_for() { # <nombre> <algoritmo> <zona>
    local dir num f
    dir="$(keydir "$1")"; num="$(printf '%03d' "$(alg_num "$2")")"
    shopt -s nullglob
    for f in "$dir"/K*+"$num"+*.key; do
        [[ -e "$f" ]] || continue
        if grep -q "^$3[[:space:]].*DNSKEY" "$f"; then
            printf '%s\n' "$f"
        fi
    done
    shopt -u nullglob
}

ensure_keys() { # <nombre> <algoritmo>
    local name="$1" alg="$2" dir zone existing ksk zsk
    [[ "$alg" == "none" ]] && return 0
    dir="$(keydir "$name")"
    zone="$(awk -F'|' -v n="$name" '$1==n{print $2}' "$MANIFEST")"
    mkdir -p "$dir"
    mapfile -t existing < <(keys_for "$name" "$alg" "$zone")
    ksk=0; zsk=0
    for f in "${existing[@]}"; do
        if grep -q 'DNSKEY 257' "$f"; then ksk=1; fi
        if grep -q 'DNSKEY 256' "$f"; then zsk=1; fi
    done
    if [[ "$ksk" -eq 0 || "$zsk" -eq 0 ]]; then
        echo "  generando llaves para $zone ($alg)"
        if [[ "$ksk" -eq 0 ]]; then
            dnssec-keygen -K "$dir" -a "$alg" -f KSK -n ZONE "$zone" >/dev/null
        fi
        if [[ "$zsk" -eq 0 ]]; then
            dnssec-keygen -K "$dir" -a "$alg" -n ZONE "$zone" >/dev/null
        fi
    fi
}

ksk_file() { # <nombre> <algoritmo>
    local name="$1" alg="$2" zone f
    zone="$(awk -F'|' -v n="$name" '$1==n{print $2}' "$MANIFEST")"
    while IFS= read -r f; do
        if grep -q 'DNSKEY 257' "$f"; then
            printf '%s\n' "$f"
            return 0
        fi
    done < <(keys_for "$name" "$alg" "$zone")
    return 1
}

ds_for() { # <nombre> <algoritmo>
    dnssec-dsfromkey -2 "$(ksk_file "$1" "$2")"
}

ds_for_maybe_bad() { # <nombre> <algoritmo> <mal>
    local name="$1" alg="$2" bad="$3" line
    line="$(ds_for "$name" "$alg")"
    if [[ "$bad" == "badds" ]]; then
        # Se altera el primer digito hexadecimal del resumen: el DS sigue
        # estando firmado por el padre, pero no corresponde al DNSKEY del hijo.
        line="$(awk '{$NF=(substr($NF,1,1)=="A"?"B":"A") substr($NF,2); print}' <<<"$line")"
    fi
    printf '%s\n' "$line"
}

tamper_zone() { # <archivo> <zona> <ip>
    python3 - "$1" "$2" "$3" <<'PYTAMPER'
import sys
path, zone, old_ip = sys.argv[1:4]
lines = open(path, encoding="utf-8").read().splitlines()
owner = ("www." + zone).lower()
changed = False
for i, line in enumerate(lines):
    parts = line.split()
    if len(parts) >= 5 and parts[0].lower() == owner and parts[-2].upper() == "A":
        parts[-1] = "203.0.113.66"
        lines[i] = " ".join(parts)
        changed = True
        break
if not changed:
    for i, line in enumerate(lines):
        parts = line.split()
        if len(parts) >= 5 and parts[-2].upper() == "A" and parts[-1] == old_ip:
            parts[-1] = "203.0.113.66"
            lines[i] = " ".join(parts)
            changed = True
            break
if not changed:
    raise SystemExit(f"no se pudo alterar {owner} en {path}")
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PYTAMPER
}

sign_zone() { # <nombre> <zona> <algoritmo> <negacion> <mal> <entrada> <salida>
    local name="$1" zone="$2" alg="$3" denial="$4" bad="$5" input="$6" output="$7"
    local args=() salt iter f
    local -a keyfiles=()
    if [[ "$denial" == nsec3:* ]]; then
        salt="${denial#nsec3:}"
        if [[ "$salt" == *:* ]]; then
            iter="${salt#*:}"
            salt="${salt%%:*}"
        else
            iter=0
        fi
        args+=(-3 "$salt")
        if [[ -n "$iter" && "$iter" != "0" ]]; then
            args+=(-H "$iter")
        fi
    fi
    mapfile -t keyfiles < <(keys_for "$name" "$alg" "$zone")
    if [[ "${#keyfiles[@]}" -eq 0 ]]; then
        echo "ERROR: no hay llaves de $zone ($alg) en $(keydir "$name")" >&2
        return 1
    fi
    if [[ "$bad" == "expired" || "$bad" == "future" ]]; then
        if [[ "$bad" == "expired" ]]; then
            args+=(-s 20200101000000 -e 20200102000000 -P)
            echo "  firmando $zone ($denial, $alg, firmas VENCIDAS a proposito)"
        else
            args+=(-s 20300101000000 -e 20300201000000 -P)
            echo "  firmando $zone ($denial, $alg, firmas con INICIO FUTURO a proposito)"
        fi
    else
        echo "  firmando $zone ($denial, $alg)"
    fi
    # Se insertan los DNSKEY y se pasan las llaves explicitas de esta zona.
    # Asi se evitan llaves viejas de otra zona que compartan directorio.
    for f in "${keyfiles[@]}"; do cat "$f"; done >>"$input"
    dnssec-signzone -o "$zone" "${args[@]}" -f "$output" "$input" "${keyfiles[@]}" >/dev/null
    if [[ "$bad" == "tamper" ]]; then
        tamper_zone "$output" "$zone" "$(awk -F'|' -v n="$name" '$1==n{print $3}' "$MANIFEST")"
        echo "    registro www.$zone alterado despues de firmar (firma invalida)"
    fi
    if [[ "$bad" == "expired" || "$bad" == "future" ]]; then
        echo "    dnssec-verify omitido (intervalo de firma anormal por diseno)"
    elif [[ "$bad" == "tamper" ]]; then
        echo "    dnssec-verify omitido (firma invalidada a proposito)"
    elif dnssec-verify -o "$zone" "$output" >/dev/null 2>&1; then
        echo "    firma verificada"
    else
        echo "    ADVERTENCIA: dnssec-verify reporto problemas en $zone" >&2
    fi
}

echo "== 1. Llaves de todas las zonas firmadas =="
while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    [[ "$sign" == "yes" ]] && ensure_keys "$name" "$alg"
done <"$MANIFEST"

# Profundidad de la zona (para firmar de hijos a padres).
depth_of() {
    local z="${1%.}"
    if [[ -z "$z" ]]; then echo 0; else
        echo $(( $(awk -v s="$z" 'BEGIN{n=gsub(/\./,".",s); print n}') + 1 ))
    fi
}

max_depth=0
while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    d="$(depth_of "$zone")"
    (( d > max_depth )) && max_depth="$d"
done <"$MANIFEST"

for ((level=max_depth; level>=0; level--)); do
    echo "== 2. Firma de zonas en nivel $level =="
    while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
        [[ -z "$name" || "$name" == \#* ]] && continue
        [[ "$sign" == "yes" ]] || continue
        [[ "$(depth_of "$zone")" == "$level" ]] || continue

        cp "$LAB/$name/zones/db.$name" "$WORK/db.$name"
        # Insertar en el padre los DS de los hijos que deben ser seguros.
        while IFS='|' read -r cname czone cip cparent csign cdenial calg cds cbad; do
            [[ -z "$cname" || "$cname" == \#* ]] && continue
            [[ "$cparent" == "$name" && "$cds" == "yes" ]] || continue
            ds_for_maybe_bad "$cname" "$calg" "$cbad" >>"$WORK/db.$name"
        done <"$MANIFEST"

        sign_zone "$name" "$zone" "$alg" "$denial" "$bad" \
            "$WORK/db.$name" "$LAB/$name/zones/db.$name.signed"
    done <"$MANIFEST"
done

echo "== 3. Trust anchor del recursivo validador =="
ROOT_ALG="$(awk -F'|' '$2=="."{print $7}' "$MANIFEST")"
read -r _owner _cls _typ keyid alg dtype digest <<<"$(ds_for root "$ROOT_ALG")"
cat >"$LAB/recursive-secure/trust-anchors.conf" <<ANCHOR
trust-anchors {
    "." static-ds $keyid $alg $dtype "$digest";
};
ANCHOR
cat "$LAB/recursive-secure/trust-anchors.conf"

echo
echo "== 4. Resumen DS publicados =="
for f in "$LAB"/dsset-*; do
    [[ -e "$f" ]] || continue
    echo "  $(basename "$f"): $(tr '\n' ' ' <"$f")"
done
echo
echo "Firma completa."
