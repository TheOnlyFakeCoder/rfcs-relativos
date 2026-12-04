# Informe: cumplimiento de DNSSEC bajo RFCs

## 1. Respaldo de la Actividad 3 v2

El respaldo se genero antes de modificar el arbol y se conserva en:

- `backup/actividad3-v2.tar.gz`
- `backup/actividad3-v2/` (contenido expandido)
- `backup/SHA256SUMS`

SHA-256 del respaldo:

```text
f0d95204ce5a5018436c7aeb717822fd1490a43875d2e297cbc482007276abe4  actividad3-v2.tar.gz
```

Por seguridad, el respaldo del repositorio excluye las llaves privadas
(`*.private`) y archivos de ejecucion (`session.key`, `named.pid`). Las llaves se
regeneran con `./dnssec-lab.sh build`; el respaldo conserva configuracion,
manifiesto, zonas, dsset y evidencia de la version 2.

## 2. Diseño del árbol

Se genero un arbol de 15 zonas: 9 firmadas y 6 inseguras. La raiz se mantiene
firmada y fue actualizada para delegar `signed.`, `unsigned.` y `test.`.

| Zona | IP | Padre | Firmada | Negación | Algoritmo | DS en padre | Mala config |
|---|---|---|---|---|---|---|---|
| `.` | `172.40.0.10` | `-` | sí | `nsec3:A1B2C3D4` | `ECDSAP256SHA256` | `na` | `none` |
| `signed.` | `172.40.0.20` | `root` | sí | `nsec3:A1B2C3D4` | `ECDSAP256SHA256` | `yes` | `none` |
| `beta.signed.` | `172.40.0.30` | `signed` | sí | `nsec3:A1B2C3D4` | `ECDSAP256SHA256` | `yes` | `none` |
| `gamma.signed.` | `172.40.0.40` | `signed` | no | `none` | `none` | `no` | `none` |
| `delta.signed.` | `172.40.0.21` | `signed` | sí | `nsec` | `ECDSAP256SHA256` | `yes` | `none` |
| `epsilon.signed.` | `172.40.0.22` | `signed` | sí | `nsec3:B2C3D4E5` | `ECDSAP256SHA256` | `yes` | `none` |
| `zeta.signed.` | `172.40.0.23` | `signed` | no | `none` | `none` | `no` | `none` |
| `unsigned.` | `172.40.0.50` | `root` | no | `none` | `none` | `no` | `none` |
| `alpha.unsigned.` | `172.40.0.51` | `unsigned` | no | `none` | `none` | `no` | `none` |
| `bravo.unsigned.` | `172.40.0.52` | `unsigned` | no | `none` | `none` | `no` | `none` |
| `charlie.unsigned.` | `172.40.0.53` | `unsigned` | no | `none` | `none` | `no` | `none` |
| `test.` | `172.40.0.60` | `root` | sí | `nsec3:C3D4E5F6` | `ECDSAP256SHA256` | `yes` | `none` |
| `expired.test.` | `172.40.0.61` | `test` | sí | `nsec3:D4E5F6A1` | `ECDSAP256SHA256` | `yes` | `expired` |
| `badalg.test.` | `172.40.0.62` | `test` | sí | `nsec` | `RSASHA1` | `yes` | `alg` |
| `nodds.test.` | `172.40.0.63` | `test` | sí | `nsec3:E5F6A1B2` | `ECDSAP256SHA256` | `no` | `nods` |

Cumplimiento del punto 2:

- La raiz conserva su firma y fue re-firmada por las nuevas delegaciones.
- Se incorporo el TLD `unsigned.` sin DNSSEC.
- Se agrego el TLD `test.`, firmado y con DS en la raiz.
- Debajo de `signed.` hay 5 hijos: `beta`, `gamma`, `delta`, `epsilon` y `zeta`.
  `delta` y `epsilon` son los 2 dominios firmados adicionales a `beta` y `gamma`.
- Debajo de `unsigned.` hay 3 hijos: `alpha`, `bravo` y `charlie`.
- Debajo de `test.` hay 3 dominios mal configurados.
- La zona `signed.` fue actualizada y re-firmada.

## 3. Configuraciones incorrectas bajo `test.`

### 3.1 `expired.test.`: firmas caducas

Las RRSIG se generaron con intervalo `2020-01-01` a `2020-01-02`. La cadena DS
existe y el DNSKEY es correcto, pero las firmas estan vencidas. El recursivo
validador devuelve `SERVFAIL`; el no validador entrega los datos con `AD=0`.

Evidencia: `evidence/actividad3/00-audit-report.txt`,
`evidence/actividad3/01-consultas-recursivos.txt`.

### 3.2 `badalg.test.`: algoritmo no autorizado

La zona esta firmada con `RSASHA1` (algoritmo 5). RFC 8624 lo clasifica como no
recomendado/no autorizado para nuevas implementaciones. BIND 9.20 aun lo valida,
por lo que el recursivo validador responde `NOERROR` con `AD=1`; la herramienta
lo reporta como incumplimiento de politica de algoritmos.

Evidencia: `evidence/actividad3/00-audit-report.txt` y
`evidence/actividad3/audit.json`.

### 3.3 `nodds.test.`: zona firmada sin DS

`nodds.test.` esta firmada, pero `test.` no publica su DS. DNSSEC no puede
construir la cadena de confianza, por lo que el validador la considera una
delegacion insegura y responde `AD=0`. La auditoria verifica que el DNSKEY del
hijo existe, pero no hay enlace criptografico con el padre.

Evidencia: `evidence/actividad3/00-audit-report.txt`.

## 4. Consultas a los dos servidores recursivos

- Recursivo con validacion DNSSEC: `172.40.0.100`.
- Recursivo sin validacion DNSSEC: `172.40.0.101`.

| Consulta | Validador `172.40.0.100` | No validador `172.40.0.101` |
| --- | --- | --- |
| `www.beta.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.delta.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.epsilon.signed.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.gamma.signed.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `www.zeta.signed.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `www.alpha.unsigned.` | `NOERROR`, `AD=0` (sin DNSSEC) | `NOERROR`, `AD=0` |
| `www.expired.test.` | `SERVFAIL` | `NOERROR`, `AD=0` |
| `www.badalg.test.` | `NOERROR`, `AD=1` | `NOERROR`, `AD=0` |
| `www.nodds.test.` | `NOERROR`, `AD=0` (sin DS) | `NOERROR`, `AD=0` |
| `noexiste.delta.signed.` | `NXDOMAIN`, `AD=1`, NSEC | `NXDOMAIN`, `AD=0` |
| `noexiste.epsilon.signed.` | `NXDOMAIN`, `AD=1`, NSEC3 | `NXDOMAIN`, `AD=0` |

Evidencia completa: `evidence/actividad3/01-consultas-recursivos.txt`,
`evidence/actividad3/recursivos.csv`, `evidence/actividad3/02-captura.txt` y
`evidence/actividad3/dnssec-actividad3.pcap`.

## 5. Herramienta de verificacion

La herramienta es `bin/dnssec_audit.py` y se ejecuta con:

```bash
./dnssec-lab.sh audit
```

Consulta directamente a los autoritativos del laboratorio y escribe:

- `evidence/actividad3/00-audit-report.txt`: informe legible.
- `evidence/actividad3/audit.json`: resultados estructurados.
- `evidence/actividad3/ttl.csv`: TTL por registro.
- `evidence/actividad3/recursivos.csv`: comparacion de recursivos.

### 5.1 DNSKEY

Verifica:

- Algoritmo y numero (RSA, ECDSA, EdDSA).
- Si el algoritmo esta autorizado por la politica adoptada (RFC 8624).
- Flags, protocolo y tipo de clave (KSK/ZSK).
- Uso de la clave y estado de las firmas que produce (valida, expirada o
  invalida).
- Correspondencia del DNSKEY con el DS publicado por el padre.

### 5.2 RRSIG

Verifica:

- Que clave (keyid) y que tipo de clave firman cada RRSet.
- Fechas de inicio y expiracion.
- Signer/autor de la firma.
- Verificacion criptografica de la firma.
- TTL original cubierto por la firma.

### 5.3 NSEC, NSEC3 y NSEC3PARAM

Verifica:

- Si la zona usa NSEC o NSEC3.
- Version, salt e iteraciones de NSEC3PARAM.
- Cobertura de nombres y tipos en la negacion.
- Zone walking real con NSEC.
- Mitigacion con NSEC3: solo hashes, sin enumeracion directa.

### 5.4 DS y cadena de confianza

Verifica:

- Digest del DS contra el DNSKEY del hijo.
- Firma del RRSet DS con las llaves del padre.
- Existencia del DS en cada enlace padre-hijo.
- Estado de la cadena completa raiz -> TLD -> hijo.
- Distincion entre cadena segura, delegacion insegura y zona bogus.

### 5.5 TTL, arbol y recursivos

- TTL de cada RRSet y contraste con el TTL de su RRSIG.
- Arbol de dependencias con marcas `[S]` segura, `[I]` insegura, `[B]` bogus y
  `[!]` politica no autorizada.
- Comparacion de `rcode` y bit `AD` entre los dos recursivos.

## 6. Metricas y consistencia con el diseño

Metricas de la ultima auditoria:

| Metrica | Valor |
| --- | ---: |
| Zonas totales | 15 |
| Zonas firmadas | 9 |
| Cadenas seguras | 6 |
| Delegaciones inseguras | 7 |
| Zonas bogus | 1 (`expired.test.`) |
| Zonas con politica no autorizada | 1 (`badalg.test.`) |
| Enlaces DS validos | 6/7 |
| Zonas con NSEC | 2 (`delta.signed.`, `badalg.test.`) |
| Zonas con NSEC3 | 7 |
| Recursivo seguro: `AD=1` | 6 |
| Recursivo seguro: `SERVFAIL` | 1 |
| Recursivo inseguro: `AD=0` | todas |
| Recursivo inseguro: `SERVFAIL` | 0 |

Los resultados son consistentes con el diseño:

- Las delegaciones sin DS (`gamma`, `zeta`, `nodds`, `unsigned` y sus hijos) son
  inseguras y no activan `AD`.
- Las zonas firmadas con DS y firmas vigentes activan `AD=1`.
- `expired.test.` es bogus por firmas vencidas.
- `badalg.test.` es criptograficamente valida para BIND, pero incumple la politica
  de algoritmos de RFC 8624.
- NSEC permite zone walking en `delta.signed.` y `badalg.test.`; NSEC3 lo mitiga
  en el resto de zonas firmadas.

## 7. Matriz de cumplimiento RFC

| Requisito | RFC / referencia | Implementacion | Evidencia | Resultado |
| --- | --- | --- | --- | --- |
| Arquitectura DNSSEC con DNSKEY, RRSIG, DS y NSEC | RFC 4033 | Zonas firmadas con KSK/ZSK y DS en el padre | `audit.json`, `00-audit-report.txt` | Cumple |
| Formato y flags de DNSKEY, RRSIG, NSEC y DS | RFC 4034 | Algoritmos 13, 5 y negacion NSEC/NSEC3 | `audit.json` | Cumple; `badalg` incumple politica |
| Validacion, bit AD y SERVFAIL ante datos bogus | RFC 4035 | Recursivo validador y no validador | `01-consultas-recursivos.txt`, `recursivos.csv` | Cumple |
| NSEC3 y NSEC3PARAM | RFC 5155 | NSEC3 con salt por zona e iteraciones 0 | `audit.json` | Cumple |
| Practicas operativas de firma y rollover | RFC 6781 | Scripts de generacion, firma y trust anchor | `bin/sign-zones.sh` | Cumple para laboratorio |
| Aclaraciones de implementacion | RFC 6840 | Validacion de cadenas y tipos de clave | `00-audit-report.txt` | Cumple |
| Politica de algoritmos | RFC 8624 | ECDSAP256SHA256 autorizado; RSASHA1 marcado | `00-audit-report.txt` | `badalg.test.` incumple a proposito |
| Iteraciones NSEC3 | RFC 9276 | 0 iteraciones | `audit.json` | Cumple |
| Zone walking con NSEC y mitigacion con NSEC3 | RFC 4034 / RFC 5155 | `delta.signed.` con NSEC; resto con NSEC3 | `00-audit-report.txt` | Cumple |
| TTL y dependencias padre-hijo | RFC 4034 / RFC 4035 | `ttl.csv` y arbol de cadenas | `ttl.csv`, `00-audit-report.txt` | Cumple |

## 8. Conclusiones

1. El arbol cumple la estructura solicitada: raiz firmada, `signed.`, `unsigned.`,
   `test.` y tres hijos por TLD, con dos dominios firmados adicionales bajo
   `signed.`.
2. La cadena de confianza funciona para las zonas con DS y firmas vigentes; el
   validador activa `AD=1` solo en esos casos.
3. Las tres fallas intencionales producen los efectos esperados:
   `expired.test.` es bogus (`SERVFAIL`), `nodds.test.` es insegura (`AD=0`) y
   `badalg.test.` es aceptada por BIND pero marcada por la auditoria como
   incumplimiento de RFC 8624.
4. La herramienta de verificacion cubre DNSKEY, RRSIG, NSEC/NSEC3/NSEC3PARAM, DS,
   cadena de confianza, zone walking, TTL, arbol y comparacion de recursivos.
5. Los datos de `audit.json`, `ttl.csv` y `recursivos.csv` son consistentes con el
   diseño teorico y con las consultas a los dos recursivos.

## 9. Reproducibilidad

```bash
./dnssec-lab.sh build     # zonas, llaves, firmas, DS y trust anchor
./dnssec-lab.sh start     # 15 autoritativos + 2 recursivos
./dnssec-lab.sh test      # consultas de verificacion
./dnssec-lab.sh audit     # regenera evidence/actividad3/
./dnssec-lab.sh capture   # captura pcap
./dnssec-lab.sh analyze   # analisis de la captura
./dnssec-lab.sh stop
```

El laboratorio usa una red aislada con `unshare -Urn` y direcciones loopback
`172.40.0.0/24`, por lo que no requiere privilegios de root ni contenedores.

## 10. Limitaciones

- Las llaves privadas no se versionan; una regeneracion produce keyid distintos a
  los de la evidencia capturada.
- BIND 9.20 aun valida RSASHA1; el incumplimiento de `badalg.test.` es de politica
  (RFC 8624), no de validacion criptografica.
- NSEC3 con iteraciones 0 sigue la recomendacion actual de RFC 9276; no se usa
  como mecanismo de seguridad adicional.
- La captura pcap corresponde al trafico del laboratorio aislado y no a Internet
  real.

## 11. Indice de evidencia

| Archivo | Contenido |
| --- | --- |
| `evidence/actividad3/00-audit-report.txt` | Auditoria DNSSEC completa |
| `evidence/actividad3/audit.json` | Resultados estructurados |
| `evidence/actividad3/ttl.csv` | TTL por registro |
| `evidence/actividad3/recursivos.csv` | `rcode` y `AD` de ambos recursivos |
| `evidence/actividad3/01-consultas-recursivos.txt` | Salida de `dig` de `./test` |
| `evidence/actividad3/02-captura.txt` | Resumen de `tshark` |
| `evidence/actividad3/03-analisis-pcap.txt` | Analisis de la traza |
| `evidence/actividad3/04-cumplimiento.txt` | Resumen de cumplimiento |
| `evidence/actividad3/dnssec-actividad3.pcap` | Traza para Wireshark |
| `captures/dnssec-lab.pcap` | Ultima captura del laboratorio |
