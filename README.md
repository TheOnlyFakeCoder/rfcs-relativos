# Cumplimiento de DNSSEC bajo RFCs

Proyecto de la actividad de verificacion de DNSSEC: respaldo de la Actividad 3 v2,
construccion de un arbol DNS firmado con dominios seguros, inseguros y mal
configurados, consultas a dos recursivos y una herramienta de auditoria que valida
los requisitos de los RFC de DNSSEC.

El informe completo esta en [`INFORME.md`](INFORME.md). La guia operativa del
laboratorio esta en [`how-to-use.txt`](how-to-use.txt).

## Requisitos de la actividad y entregables

| Punto solicitado | Implementacion / evidencia |
| --- | --- |
| 1. Respaldo de la Actividad 3 v2 | `backup/actividad3-v2.tar.gz` y `backup/actividad3-v2/`; checksum en `backup/SHA256SUMS`. |
| 2. Arbol DNS con raiz, `signed`, `unsigned`, `test` y 3 hijos por TLD | Manifiesto `lab.conf`; generacion con `bin/build-tree.sh`; firma con `bin/sign-zones.sh`. |
| 2a. `signed` con 2 dominios firmados adicionales a `beta` y `gamma` | `delta.signed.` y `epsilon.signed.` firmados con DS; `zeta.signed.` queda inseguro. |
| 3. Consultas con los 2 recursivos | `evidence/actividad3/01-consultas-recursivos.txt`, `recursivos.csv` y `02-captura.txt`. |
| 4. 3 dominios mal configurados bajo `test` | `expired.test.`, `badalg.test.` y `nodds.test.`. |
| 5. Herramienta de verificacion | `bin/dnssec_audit.py` (comando `./dnssec-lab.sh audit`). |
| 6. TTL, arbol, cadena DS y metricas | `evidence/actividad3/00-audit-report.txt`, `audit.json`, `ttl.csv` y `04-cumplimiento.txt`. |

## Diseno del arbol

El arbol tiene 15 zonas: 9 firmadas y 6 inseguras. La raiz y los TLD `signed.` y
`test.` tienen DS en su padre. Las delegaciones sin DS se comportan como islas
inseguras, tal como exige DNSSEC.

```text
.
├── signed.                         firmada, NSEC3, DS
│   ├── beta.signed.                firmada, NSEC3, DS
│   ├── gamma.signed.               insegura, sin DS
│   ├── delta.signed.               firmada, NSEC, DS
│   ├── epsilon.signed.             firmada, NSEC3 (salt distinto), DS
│   └── zeta.signed.                insegura, sin DS
├── unsigned.                       insegura
│   ├── alpha.unsigned.
│   ├── bravo.unsigned.
│   └── charlie.unsigned.
└── test.                           firmada, NSEC3, DS
    ├── expired.test.               firmas vencidas
    ├── badalg.test.                RSASHA1 (politica no autorizada)
    └── nodds.test.                 firmada pero sin DS en test.
```

La tabla completa, con IPs, algoritmos, negacion y DS, esta en
[`INFORME.md`](INFORME.md#2-diseño-del-árbol).

## Configuraciones incorrectas intencionales

| Zona | Falla | Resultado esperado |
| --- | --- | --- |
| `expired.test.` | RRSIG con validez 2020-01-01 a 2020-01-02 | El recursivo validador devuelve `SERVFAIL`. |
| `badalg.test.` | Firmada con `RSASHA1` (algoritmo 5), no autorizado por RFC 8624 | BIND 9.20 aun la valida (`AD=1`), pero la auditoria la marca como politica no autorizada. |
| `nodds.test.` | Zona firmada sin DS en `test.` | El validador la trata como insegura (`AD=0`), sin cadena de confianza. |

## Herramienta de verificacion

`bin/dnssec_audit.py` consulta los servidores autoritativos y verifica:

- **DNSKEY**: algoritmo, numero, familia, flags, protocolo, tipo KSK/ZSK, estado y
  correspondencia con el DS del padre.
- **RRSIG**: clave y keyid que firman cada RRSet, fechas de inicio/expiracion,
  signer, verificacion criptografica y TTL original.
- **NSEC / NSEC3 / NSEC3PARAM**: version, salt, iteraciones y tipo de negacion.
- **DS**: digest contra el DNSKEY del hijo, firma del RRSet DS con las llaves del
  padre y estado de la cadena completa raiz -> TLD -> hijo.
- **Zone walking**: enumeracion real con NSEC y demostracion de la mitigacion con
  NSEC3.
- **TTL**: TTL de cada RRSet y comparacion con el TTL de su RRSIG.
- **Arbol y recursivos**: dependencias padre-hijo y comparacion de `rcode`/`AD`
  entre el recursivo validador (`172.40.0.100`) y el no validador
  (`172.40.0.101`).

Salidas generadas:

```text
evidence/actividad3/00-audit-report.txt   informe legible completo
evidence/actividad3/audit.json            resultados estructurados
evidence/actividad3/ttl.csv               TTL por registro
evidence/actividad3/recursivos.csv        comparacion de ambos recursivos
```

## Como reproducir

Dependencias: BIND 9.20 (`named`, `dig`, `dnssec-keygen`, `dnssec-signzone`,
`dnssec-dsfromkey`, `dnssec-verify`), Python 3, `unshare`, `tshark` opcional.
`dnspython` esta incluido en `bin/vendor`.

```bash
# 1. Regenerar zonas, llaves, firmas, DS y trust anchor
./dnssec-lab.sh build

# 2. Levantar los 15 autoritativos y los 2 recursivos en la red aislada
./dnssec-lab.sh start

# 3. Consultas de verificacion DNSSEC
./dnssec-lab.sh test

# 4. Auditoria completa (escribe evidence/actividad3/)
./dnssec-lab.sh audit

# 5. Captura y analisis de trafico
./dnssec-lab.sh capture
./dnssec-lab.sh analyze

# 6. Detener el laboratorio
./dnssec-lab.sh stop
```

Nota: las llaves privadas no se incluyen en el repositorio. `./dnssec-lab.sh build`
las regenera; por eso los keyid de una ejecucion nueva pueden diferir de los
capturados en `evidence/actividad3/`.

## Resultados esperados

| Consulta | Recursivo validador `172.40.0.100` | Recursivo no validador `172.40.0.101` |
| --- | --- | --- |
| `www.beta.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.delta.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.epsilon.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.gamma.signed.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `www.zeta.signed.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `www.alpha.unsigned.` | `NOERROR`, `AD=0` (sin DNSSEC) | `NOERROR`, `AD=0` |
| `www.expired.test.` | `SERVFAIL` | `NOERROR`, `AD=0` |
| `www.badalg.test.` | `NOERROR`, `AD=1` (BIND aun acepta RSASHA1) | `NOERROR`, `AD=0` |
| `www.nodds.test.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `noexiste.delta.signed.` | `NXDOMAIN`, `AD=1`, NSEC | `NXDOMAIN`, `AD=0` |
| `noexiste.epsilon.signed.` | `NXDOMAIN`, `AD=1`, NSEC3 | `NXDOMAIN`, `AD=0` |

## Estructura

```text
lab.conf                         manifiesto de las 15 zonas
dnssec-lab.sh                    CLI del laboratorio
how-to-use.txt                   guia operativa
bin/build-tree.sh                genera directorios, named.conf y zonas fuente
bin/sign-zones.sh                genera llaves, DS, firmas y trust anchor
bin/lab-ns.sh                    levanta los 17 named en la red aislada
bin/dnssec_audit.py              herramienta de verificacion
bin/vendor/                      dnspython incluido
backup/                          respaldo saneado de la Actividad 3 v2
evidence/actividad3/             evidencia de auditoria, consultas, pcap y metricas
captures/                        captura pcap del laboratorio
```

## Referencias RFC

- RFC 4033: introduccion y arquitectura de DNSSEC.
- RFC 4034: DNSKEY, RRSIG, NSEC y DS.
- RFC 4035: protocolo, validacion y bit AD.
- RFC 5155: NSEC3 y NSEC3PARAM.
- RFC 6781: practicas operativas de DNSSEC.
- RFC 6840: aclaraciones de implementacion.
- RFC 8624: politica de algoritmos (RSASHA1 no recomendado).
- RFC 9276: recomendaciones de iteraciones NSEC3 (0 iteraciones).
