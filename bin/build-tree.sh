#!/usr/bin/env bash
#
# Construye el arbol DNS de la Actividad 3 v2 a partir de lab.conf.
# Genera: directorios de servidor, named.conf y zonas SIN firmar (fuente).
# La firma y el encadenamiento DS los realiza bin/sign-zones.sh.
#
set -euo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB"
MANIFEST="$LAB/lab.conf"
SERIAL=2026120301

zone_ns() { # <zona>
    if [[ "$1" == "." ]]; then echo "ns.root."; else echo "ns.$1"; fi
}
zone_admin() {
    if [[ "$1" == "." ]]; then echo "admin.root."; else echo "admin.$1"; fi
}
strip_dot() { local z="$1"; echo "${z%.}"; }

write_header() { # <archivo> <zona>
    local f="$1" z="$2" ns admin
    ns="$(zone_ns "$z")"; admin="$(zone_admin "$z")"
    cat >"$f" <<ZONE
\$TTL 86400
\$ORIGIN $z

@ IN SOA $ns $admin (
    $SERIAL
    3600
    900
    604800
    86400
)

@ IN NS $ns
$ns IN A __IP__
ZONE
}

append_rr() { # <archivo> <texto>
    printf '%s\n' "$2" >>"$1"
}

echo "== Generando directorios, named.conf y zonas fuente =="

while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    mkdir -p "$LAB/$name/zones"
    out="zones/db.$name"
    [[ "$sign" == "yes" ]] && out="zones/db.$name.signed"
    zname="$(strip_dot "$zone")"
    [[ "$zone" == "." ]] && zname="."
    cat >"$LAB/$name/named.conf" <<CONF
options {
    directory "$name";
    pid-file "named.pid";
    session-keyfile "session.key";

    listen-on { $ip; };
    listen-on-v6 { none; };

    recursion no;
    dnssec-validation no;
    allow-query { any; };
};

zone "$zname" {
    type primary;
    file "$out";
};
CONF
done <"$MANIFEST"

# Zonas fuente, primero cabecera y luego delegaciones + registros propios.
while IFS='|' read -r name zone ip parent sign denial alg ds bad; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    f="$LAB/$name/zones/db.$name"
    write_header "$f" "$zone"
    sed -i "s|__IP__|$ip|" "$f"

    # Delegaciones de los hijos declarados en el manifiesto.
    while IFS='|' read -r cname czone cip cparent csign cdenial calg cds cbad; do
        [[ -z "$cname" || "$cname" == \#* ]] && continue
        [[ "$cparent" == "$name" ]] || continue
        cns="ns.$czone"
        {
            echo
            echo "; delegacion $czone (DS se agrega en la firma si corresponde)"
            echo "$czone IN NS $cns"
            echo "$cns IN A $cip"
        } >>"$f"
    done <"$MANIFEST"

    # Registros de servicio para cada zona (excepto la raiz).
    if [[ "$zone" != "." ]]; then
        nshort="${zone%.}"
        {
            echo
            echo "; registros locales"
            echo "www.$zone IN A $ip"
            echo "mail.$zone IN A $ip"
            echo "vpn.$zone IN A $ip"
            echo "txt.$zone IN TXT \"zona $nshort actividad3\""
        } >>"$f"
        if [[ "$name" == "delta" ]]; then
            {
                echo "api.$zone IN A $ip"
                echo "db.$zone IN A $ip"
                echo "ftp.$zone IN A $ip"
                echo "portal.$zone IN A $ip"
            } >>"$f"
        fi
    fi
done <"$MANIFEST"

echo "  arbol generado: $(grep -vcE '^#|^$' "$MANIFEST") zonas"
echo "  (la raiz y signed se regeneran con sus nuevas delegaciones)"
