use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, bail};

use crate::model::{Algorithm, BadConfig, Denial, DsMode, ZoneSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Basic,
    Activity3,
    Full,
}

impl FromStr for Preset {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "basic" | "basico" | "básico" => Ok(Preset::Basic),
            "activity3" | "actividad3" | "act3" | "v2" => Ok(Preset::Activity3),
            "full" | "completo" | "all" | "todas" => Ok(Preset::Full),
            _ => bail!("preset no soportado (basic, activity3, full): {value}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ChildSpec {
    pub name: String,
    pub parent: String,
    pub signed: Option<bool>,
    pub algorithm: Option<Algorithm>,
    pub denial: Option<Denial>,
    pub ds: Option<DsMode>,
    pub bad: Option<BadConfig>,
    pub ip: Option<String>,
}

impl ChildSpec {
    pub fn parse(spec: &str) -> Result<Self> {
        let mut child = ChildSpec::default();
        for item in spec.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (key, value) = item
                .split_once('=')
                .with_context(|| format!("opcion de hijo invalida (use clave=valor): {item}"))?;
            match key.trim().to_ascii_lowercase().as_str() {
                "name" | "nombre" => child.name = value.trim().to_string(),
                "parent" | "padre" => child.parent = value.trim().trim_end_matches('.').to_string(),
                "signed" | "firmado" => child.signed = Some(parse_bool(value)?),
                "alg" | "algorithm" | "algoritmo" => {
                    child.algorithm = Some(Algorithm::from_str(value)?)
                }
                "denial" | "negacion" | "negación" => {
                    child.denial = Some(Denial::from_str(value)?)
                }
                "ds" => child.ds = Some(DsMode::from_str(value)?),
                "bad" | "mala" | "mal_config" => child.bad = Some(BadConfig::from_str(value)?),
                "ip" => child.ip = Some(value.trim().to_string()),
                other => bail!("clave de hijo no soportada: {other}"),
            }
        }
        if child.name.is_empty() {
            bail!("--child requiere name=...");
        }
        if child.parent.is_empty() {
            bail!("--child requiere parent=... en {spec}");
        }
        Ok(child)
    }
}

fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "si" | "sí" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        _ => bail!("valor booleano invalido: {value}"),
    }
}

#[derive(Debug, Clone)]
pub struct GenOptions {
    pub preset: Option<Preset>,
    pub domains: Option<usize>,
    pub children_per_tld: usize,
    pub signed_tlds: Vec<String>,
    pub unsigned_tlds: Vec<String>,
    pub signed_children: usize,
    pub algorithm: Algorithm,
    pub algorithms: Vec<Algorithm>,
    pub denial: Denial,
    pub denials: Vec<Denial>,
    pub bad_configs: Vec<BadConfig>,
    pub bad_algorithm: Algorithm,
    pub ip_prefix: String,
    pub ip_start: u8,
    pub root_ip: Option<String>,
    pub name_prefix: String,
    pub children: Vec<ChildSpec>,
    pub all_options: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            preset: None,
            domains: None,
            children_per_tld: 3,
            signed_tlds: vec!["signed".into(), "test".into()],
            unsigned_tlds: vec!["unsigned".into()],
            signed_children: 2,
            algorithm: Algorithm::EcdsaP256,
            algorithms: Vec::new(),
            denial: Denial::nsec3("A1B2C3D4", 0),
            denials: Vec::new(),
            bad_configs: vec![BadConfig::Expired, BadConfig::BadAlg, BadConfig::NoDs],
            bad_algorithm: Algorithm::Rsasha1,
            ip_prefix: "172.40.0".into(),
            ip_start: 10,
            root_ip: None,
            name_prefix: String::new(),
            children: Vec::new(),
            all_options: false,
        }
    }
}

struct IpPool {
    base: u32,
    base_third: u8,
    offset: u32,
    used: HashSet<String>,
}

impl IpPool {
    fn new(prefix: &str, start: u8) -> Result<Self> {
        let octets = parse_prefix(prefix)?;
        let base = Ipv4Addr::new(octets[0], octets[1], octets[2], 0);
        Ok(Self {
            base: u32::from(base),
            base_third: octets[2],
            offset: start as u32,
            used: HashSet::new(),
        })
    }

    fn reserve(&mut self, ip: &str) -> Result<()> {
        let addr: Ipv4Addr = ip.parse().with_context(|| format!("IP invalida: {ip}"))?;
        if !self.used.insert(addr.to_string()) {
            bail!("IP duplicada: {ip}");
        }
        Ok(())
    }

    fn next(&mut self) -> Result<String> {
        loop {
            let raw = self
                .base
                .checked_add(self.offset)
                .context("se agotaron las direcciones IP del pool")?;
            self.offset += 1;
            let addr = Ipv4Addr::from(raw);
            let octets = addr.octets();
            if octets[3] == 0 || octets[3] == 255 {
                continue;
            }
            if octets[2] == self.base_third && (octets[3] == 100 || octets[3] == 101) {
                continue;
            }
            let ip = addr.to_string();
            if self.used.insert(ip.clone()) {
                return Ok(ip);
            }
        }
    }
}

fn parse_prefix(prefix: &str) -> Result<[u8; 3]> {
    let parts: Vec<&str> = prefix.trim().split('.').collect();
    if parts.len() != 3 {
        bail!("--ip-prefix debe tener tres octetos, por ejemplo 172.40.0: {prefix}");
    }
    let mut out = [0u8; 3];
    for (i, part) in parts.iter().enumerate() {
        out[i] = part
            .parse::<u8>()
            .with_context(|| format!("octeto invalido en --ip-prefix: {prefix}"))?;
    }
    Ok(out)
}

const CHILD_NAMES: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    "uniform", "victor", "whiskey", "xray", "yankee", "zulu", "greek", "lambda", "sigma", "omega",
    "north", "south", "east", "west", "red", "green", "blue", "white", "black", "gold", "silver",
    "bronze", "cero", "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve",
    "diez",
];

fn child_name(index: usize, prefix: &str) -> String {
    let base = if index < CHILD_NAMES.len() {
        CHILD_NAMES[index].to_string()
    } else {
        format!("child{:03}", index + 1)
    };
    if prefix.is_empty() {
        base
    } else {
        format!("{}-{base}", prefix.trim_matches('-'))
    }
}

fn normalize_tld(value: &str) -> Result<String> {
    let tld = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if tld.is_empty() {
        bail!("nombre de TLD vacio");
    }
    if !tld
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("nombre de TLD invalido: {value}");
    }
    Ok(tld)
}

fn denial_for(index: usize, opts: &GenOptions) -> Denial {
    if opts.denials.is_empty() {
        return opts.denial.clone();
    }
    opts.denials[index % opts.denials.len()].clone()
}

fn algorithm_for(index: usize, opts: &GenOptions) -> Algorithm {
    if opts.algorithms.is_empty() {
        return opts.algorithm;
    }
    opts.algorithms[index % opts.algorithms.len()]
}

pub fn generate(opts: &GenOptions) -> Result<Vec<ZoneSpec>> {
    let mut actual = opts.clone();
    if opts.all_options || matches!(opts.preset, Some(Preset::Full)) {
        actual.algorithms = Algorithm::ALL.to_vec();
        actual.denials = vec![
            Denial::nsec3(
                actual
                    .denial
                    .salt
                    .clone()
                    .unwrap_or_else(|| "A1B2C3D4".into()),
                actual.denial.iterations,
            ),
            Denial::nsec(),
            Denial::nsec3(
                rotate_salt(actual.denial.salt.as_deref().unwrap_or("A1B2C3D4"), 1),
                actual.denial.iterations,
            ),
        ];
        actual.bad_configs = BadConfig::ALL.to_vec();
        let tld_count = actual.signed_tlds.len() + actual.unsigned_tlds.len();
        let span = actual
            .algorithms
            .len()
            .max(actual.denials.len())
            .max(actual.bad_configs.len())
            .max(1);
        let needed = (span + 1) * tld_count.max(1);
        if actual.domains.is_none_or(|d| d < needed) {
            actual.domains = Some(needed);
        }
        if actual.signed_children < span {
            actual.signed_children = span;
        }
    }

    let mut zones = match actual.preset {
        Some(Preset::Activity3) => activity3_zones(&actual)?,
        _ => generic_zones(&actual)?,
    };

    if !actual.children.is_empty() {
        merge_explicit_children(&mut zones, &actual)?;
    }

    validate_zone_set(&zones)?;
    Ok(zones)
}

fn rotate_salt(salt: &str, amount: u32) -> String {
    if salt == "-" || salt.is_empty() {
        return salt.to_string();
    }
    let parsed = u32::from_str_radix(salt, 16).unwrap_or(0);
    let width = salt.len().max(8);
    format!("{:0width$X}", parsed.wrapping_add(amount), width = width)
}

fn activity3_zones(opts: &GenOptions) -> Result<Vec<ZoneSpec>> {
    let ecdsa = Algorithm::EcdsaP256;
    let zones = vec![
        zone(
            "root",
            ".",
            "172.40.0.10",
            None,
            true,
            Denial::nsec3("A1B2C3D4", 0),
            Some(ecdsa),
            DsMode::Na,
            BadConfig::None,
        ),
        zone(
            "signed",
            "signed.",
            "172.40.0.20",
            Some("root"),
            true,
            Denial::nsec3("A1B2C3D4", 0),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::None,
        ),
        zone(
            "beta",
            "beta.signed.",
            "172.40.0.30",
            Some("signed"),
            true,
            Denial::nsec3("A1B2C3D4", 0),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::None,
        ),
        zone(
            "gamma",
            "gamma.signed.",
            "172.40.0.40",
            Some("signed"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "delta",
            "delta.signed.",
            "172.40.0.21",
            Some("signed"),
            true,
            Denial::nsec(),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::None,
        ),
        zone(
            "epsilon",
            "epsilon.signed.",
            "172.40.0.22",
            Some("signed"),
            true,
            Denial::nsec3("B2C3D4E5", 0),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::None,
        ),
        zone(
            "zeta",
            "zeta.signed.",
            "172.40.0.23",
            Some("signed"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "unsigned",
            "unsigned.",
            "172.40.0.50",
            Some("root"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "alpha",
            "alpha.unsigned.",
            "172.40.0.51",
            Some("unsigned"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "bravo",
            "bravo.unsigned.",
            "172.40.0.52",
            Some("unsigned"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "charlie",
            "charlie.unsigned.",
            "172.40.0.53",
            Some("unsigned"),
            false,
            Denial::none(),
            None,
            DsMode::No,
            BadConfig::None,
        ),
        zone(
            "test",
            "test.",
            "172.40.0.60",
            Some("root"),
            true,
            Denial::nsec3("C3D4E5F6", 0),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::None,
        ),
        zone(
            "expired",
            "expired.test.",
            "172.40.0.61",
            Some("test"),
            true,
            Denial::nsec3("D4E5F6A1", 0),
            Some(ecdsa),
            DsMode::Yes,
            BadConfig::Expired,
        ),
        zone(
            "badalg",
            "badalg.test.",
            "172.40.0.62",
            Some("test"),
            true,
            Denial::nsec(),
            Some(Algorithm::Rsasha1),
            DsMode::Yes,
            BadConfig::BadAlg,
        ),
        zone(
            "nodds",
            "nodds.test.",
            "172.40.0.63",
            Some("test"),
            true,
            Denial::nsec3("E5F6A1B2", 0),
            Some(ecdsa),
            DsMode::No,
            BadConfig::NoDs,
        ),
    ];
    let _ = opts;
    Ok(zones)
}

#[allow(clippy::too_many_arguments)]
fn zone(
    name: &str,
    zone: &str,
    ip: &str,
    parent: Option<&str>,
    sign: bool,
    denial: Denial,
    algorithm: Option<Algorithm>,
    ds: DsMode,
    bad: BadConfig,
) -> ZoneSpec {
    ZoneSpec {
        name: name.to_string(),
        zone: zone.to_string(),
        ip: ip.to_string(),
        parent: parent.map(ToString::to_string),
        sign,
        denial,
        algorithm,
        ds,
        bad,
    }
}

fn generic_zones(opts: &GenOptions) -> Result<Vec<ZoneSpec>> {
    let mut signed_tlds = Vec::new();
    for tld in &opts.signed_tlds {
        let tld = normalize_tld(tld)?;
        if !signed_tlds.contains(&tld) {
            signed_tlds.push(tld);
        }
    }
    let mut unsigned_tlds = Vec::new();
    for tld in &opts.unsigned_tlds {
        let tld = normalize_tld(tld)?;
        if signed_tlds.contains(&tld) {
            bail!("el TLD {tld} aparece como firmado y no firmado a la vez");
        }
        if !unsigned_tlds.contains(&tld) {
            unsigned_tlds.push(tld);
        }
    }
    if signed_tlds.is_empty() && unsigned_tlds.is_empty() {
        bail!("debe indicar al menos un TLD firmado o no firmado");
    }

    let mut pool = IpPool::new(&opts.ip_prefix, opts.ip_start)?;
    let root_ip = match &opts.root_ip {
        Some(ip) => {
            pool.reserve(ip)?;
            ip.clone()
        }
        None => pool.next()?,
    };
    let root_denial = opts.denial.clone();
    let mut zones = vec![zone(
        "root",
        ".",
        &root_ip,
        None,
        true,
        root_denial,
        Some(opts.algorithm),
        DsMode::Na,
        BadConfig::None,
    )];

    let mut tlds: Vec<(String, bool)> = Vec::new();
    for tld in signed_tlds {
        tlds.push((tld, true));
    }
    for tld in unsigned_tlds {
        tlds.push((tld, false));
    }

    let counts = child_counts(tlds.len(), opts);
    let mut child_seq = 0usize;
    let mut zone_seq = 1usize;

    for (tld_index, (tld, tld_signed)) in tlds.iter().enumerate() {
        let tld_alg = if *tld_signed {
            Some(algorithm_for(zone_seq, opts))
        } else {
            None
        };
        let tld_denial = if *tld_signed {
            denial_for(zone_seq, opts)
        } else {
            Denial::none()
        };
        let tld_zone = format!("{tld}.");
        let tld_ip = pool.next()?;
        zones.push(zone(
            tld,
            &tld_zone,
            &tld_ip,
            Some("root"),
            *tld_signed,
            tld_denial,
            tld_alg,
            if *tld_signed { DsMode::Yes } else { DsMode::No },
            BadConfig::None,
        ));
        zone_seq += 1;

        let is_test = tld == "test";
        for child_index in 0..counts[tld_index] {
            let directory = child_name(child_seq, &opts.name_prefix);
            child_seq += 1;
            let child_zone = format!("{directory}.{tld_zone}");
            let child_ip = pool.next()?;

            let bad = if is_test && !opts.bad_configs.is_empty() {
                opts.bad_configs[child_index % opts.bad_configs.len()]
            } else {
                BadConfig::None
            };

            let (sign, ds, alg, denial) = if *tld_signed {
                match bad {
                    BadConfig::None => {
                        if child_index < opts.signed_children || is_test {
                            (
                                true,
                                DsMode::Yes,
                                Some(algorithm_for(zone_seq, opts)),
                                denial_for(zone_seq, opts),
                            )
                        } else {
                            (false, DsMode::No, None, Denial::none())
                        }
                    }
                    BadConfig::NoDs => (
                        true,
                        DsMode::No,
                        Some(algorithm_for(zone_seq, opts)),
                        denial_for(zone_seq, opts),
                    ),
                    BadConfig::BadAlg => (
                        true,
                        DsMode::Yes,
                        Some(opts.bad_algorithm),
                        denial_for(zone_seq, opts),
                    ),
                    BadConfig::BadDs => (
                        true,
                        DsMode::Yes,
                        Some(algorithm_for(zone_seq, opts)),
                        denial_for(zone_seq, opts),
                    ),
                    BadConfig::Expired | BadConfig::Future | BadConfig::Tamper => (
                        true,
                        DsMode::Yes,
                        Some(algorithm_for(zone_seq, opts)),
                        denial_for(zone_seq, opts),
                    ),
                }
            } else {
                (false, DsMode::No, None, Denial::none())
            };

            zones.push(zone(
                &directory,
                &child_zone,
                &child_ip,
                Some(tld),
                sign,
                denial,
                alg,
                ds,
                bad,
            ));
            zone_seq += 1;
        }
    }

    Ok(zones)
}

fn child_counts(tld_count: usize, opts: &GenOptions) -> Vec<usize> {
    if let Some(total) = opts.domains {
        let mut counts = vec![0usize; tld_count];
        for i in 0..total {
            counts[i % tld_count] += 1;
        }
        counts
    } else {
        vec![opts.children_per_tld; tld_count]
    }
}

fn merge_explicit_children(zones: &mut Vec<ZoneSpec>, opts: &GenOptions) -> Result<()> {
    let mut pool = IpPool::new(&opts.ip_prefix, opts.ip_start)?;
    for z in zones.iter() {
        pool.reserve(&z.ip)?;
    }

    for child in &opts.children {
        let parent = zones
            .iter()
            .find(|z| z.name == child.parent)
            .with_context(|| {
                format!(
                    "el padre '{}' no existe para el hijo '{}'",
                    child.parent, child.name
                )
            })?
            .clone();

        let directory = child.name.trim().trim_end_matches('.').to_ascii_lowercase();
        if directory.is_empty()
            || !directory
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("nombre de hijo invalido: {}", child.name);
        }
        let zone_name = if parent.zone == "." {
            format!("{directory}.")
        } else {
            format!("{directory}.{}", parent.zone)
        };
        let bad = child.bad.unwrap_or(BadConfig::None);
        let signed = child.signed.unwrap_or(true);
        let (alg, denial, ds) = if signed {
            let alg = child.algorithm.or(match bad {
                BadConfig::BadAlg => Some(opts.bad_algorithm),
                _ => Some(opts.algorithm),
            });
            let denial = child.denial.clone().unwrap_or_else(|| opts.denial.clone());
            let ds = child.ds.unwrap_or(match bad {
                BadConfig::NoDs => DsMode::No,
                _ => DsMode::Yes,
            });
            (alg, denial, ds)
        } else {
            (None, Denial::none(), DsMode::No)
        };
        let ip = match &child.ip {
            Some(ip) => {
                pool.reserve(ip)?;
                ip.clone()
            }
            None => pool.next()?,
        };

        let zone = ZoneSpec {
            name: directory.clone(),
            zone: zone_name,
            ip,
            parent: Some(parent.name.clone()),
            sign: signed,
            denial,
            algorithm: alg,
            ds,
            bad,
        };

        if let Some(pos) = zones.iter().position(|z| z.name == directory) {
            if zones[pos].zone != zone.zone {
                bail!(
                    "el nombre de directorio '{}' ya existe para otra zona",
                    directory
                );
            }
            zones[pos] = zone;
        } else {
            zones.push(zone);
        }
    }
    Ok(())
}

pub fn validate_zone_set(zones: &[ZoneSpec]) -> Result<()> {
    if zones.is_empty() {
        bail!("no se genero ninguna zona");
    }
    let mut by_name: HashMap<&str, &ZoneSpec> = HashMap::new();
    let mut ips = HashSet::new();
    let mut zone_names = HashSet::new();
    let mut roots = 0usize;

    for z in zones {
        if z.name.is_empty() {
            bail!("hay una zona con nombre de directorio vacio");
        }
        if by_name.insert(z.name.as_str(), z).is_some() {
            bail!("nombre de directorio duplicado: {}", z.name);
        }
        if !zone_names.insert(z.zone.as_str()) {
            bail!("nombre de zona duplicado: {}", z.zone);
        }
        if !ips.insert(z.ip.as_str()) {
            bail!("IP duplicada: {}", z.ip);
        }
        z.ip.parse::<Ipv4Addr>()
            .with_context(|| format!("IP invalida en {}: {}", z.zone, z.ip))?;
        if z.is_root() {
            roots += 1;
            if z.name != "root" || z.zone != "." {
                bail!("la raiz debe llamarse root y usar la zona .");
            }
        }
        if z.sign {
            if z.algorithm.is_none() {
                bail!("la zona firmada {} no tiene algoritmo", z.zone);
            }
            if z.denial.kind == crate::model::DenialKind::None {
                bail!("la zona firmada {} no tiene metodo de negacion", z.zone);
            }
        } else {
            if z.algorithm.is_some() {
                bail!("la zona no firmada {} no debe tener algoritmo", z.zone);
            }
            if z.denial.kind != crate::model::DenialKind::None {
                bail!(
                    "la zona no firmada {} no debe tener negacion DNSSEC",
                    z.zone
                );
            }
            if z.ds == DsMode::Yes {
                bail!(
                    "la zona no firmada {} no puede tener DS en el padre",
                    z.zone
                );
            }
        }
        if z.bad == BadConfig::NoDs && z.ds != DsMode::No {
            bail!("{} tiene bad=nods pero ds={}", z.zone, z.ds);
        }
        if z.bad != BadConfig::NoDs && !z.sign && z.ds == DsMode::Yes {
            bail!("{} es insegura pero declara DS", z.zone);
        }
    }

    if roots != 1 {
        bail!("debe existir exactamente una raiz, se encontraron {roots}");
    }

    for z in zones {
        if let Some(parent) = &z.parent
            && !by_name.contains_key(parent.as_str())
        {
            bail!(
                "la zona {} referencia un padre inexistente: {}",
                z.zone,
                parent
            );
        }
    }

    for z in zones {
        if !z.is_root() && !z.zone.ends_with(&format!(".{}", parent_zone(zones, z)?)) {
            bail!(
                "la zona {} no termina con el nombre de su padre {}",
                z.zone,
                parent_zone(zones, z)?
            );
        }
    }

    for z in zones {
        let mut seen = HashSet::new();
        let mut current = Some(z);
        while let Some(cur) = current {
            if !seen.insert(cur.name.clone()) {
                bail!("ciclo de padres detectado en {}", z.zone);
            }
            current = cur
                .parent
                .as_ref()
                .and_then(|p| zones.iter().find(|candidate| &candidate.name == p));
        }
    }

    Ok(())
}

fn parent_zone<'a>(zones: &'a [ZoneSpec], child: &ZoneSpec) -> Result<&'a str> {
    let parent_name = child
        .parent
        .as_ref()
        .with_context(|| format!("{} no tiene padre", child.zone))?;
    let parent = zones
        .iter()
        .find(|z| &z.name == parent_name)
        .with_context(|| format!("padre inexistente: {parent_name}"))?;
    Ok(if parent.zone == "." {
        ""
    } else {
        parent.zone.as_str()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity3_matches_expected_shape() {
        let opts = GenOptions {
            preset: Some(Preset::Activity3),
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        assert_eq!(zones.len(), 15);
        assert_eq!(zones.iter().filter(|z| z.sign).count(), 9);
        assert_eq!(zones.iter().filter(|z| z.bad != BadConfig::None).count(), 3);
        assert!(
            zones
                .iter()
                .any(|z| z.zone == "delta.signed."
                    && z.denial.kind == crate::model::DenialKind::Nsec)
        );
        assert!(
            zones
                .iter()
                .any(|z| z.zone == "expired.test." && z.bad == BadConfig::Expired)
        );
        assert!(
            zones
                .iter()
                .any(|z| z.zone == "badalg.test." && z.algorithm == Some(Algorithm::Rsasha1))
        );
        assert!(
            zones
                .iter()
                .any(|z| z.zone == "nodds.test." && z.ds == DsMode::No)
        );
    }

    #[test]
    fn generic_domains_are_distributed_and_ips_unique() {
        let opts = GenOptions {
            domains: Some(7),
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        assert_eq!(zones.len(), 1 + 3 + 7);
        let mut ips = HashSet::new();
        for zone in &zones {
            assert!(ips.insert(zone.ip.clone()), "IP repetida {}", zone.ip);
        }
        let signed_children = zones
            .iter()
            .filter(|z| z.parent.as_deref() == Some("signed"))
            .count();
        let test_children = zones
            .iter()
            .filter(|z| z.parent.as_deref() == Some("test"))
            .count();
        let unsigned_children = zones
            .iter()
            .filter(|z| z.parent.as_deref() == Some("unsigned"))
            .count();
        assert_eq!(signed_children + test_children + unsigned_children, 7);
        assert!(signed_children >= 2 && test_children >= 2 && unsigned_children >= 2);
    }

    #[test]
    fn full_options_cover_every_algorithm_denial_and_bad_config() {
        let opts = GenOptions {
            all_options: true,
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        for alg in Algorithm::ALL {
            assert!(
                zones.iter().any(|z| z.algorithm == Some(alg)),
                "falta algoritmo {alg}"
            );
        }
        for bad in BadConfig::ALL {
            assert!(
                zones.iter().any(|z| z.bad == bad),
                "falta mala configuracion {bad}"
            );
        }
        assert!(
            zones
                .iter()
                .any(|z| z.denial.kind == crate::model::DenialKind::Nsec)
        );
        assert!(
            zones
                .iter()
                .any(|z| z.denial.kind == crate::model::DenialKind::Nsec3)
        );
    }

    #[test]
    fn explicit_child_is_added_with_requested_options() {
        let opts = GenOptions {
            children: vec![ChildSpec::parse(
                "name=custom,parent=signed,signed=yes,alg=ED25519,denial=nsec,ds=yes,bad=none,ip=172.40.0.200",
            )
            .unwrap()],
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        let child = zones.iter().find(|z| z.name == "custom").unwrap();
        assert_eq!(child.zone, "custom.signed.");
        assert_eq!(child.algorithm, Some(Algorithm::Ed25519));
        assert_eq!(child.ip, "172.40.0.200");
        assert_eq!(child.denial.kind, crate::model::DenialKind::Nsec);
    }

    #[test]
    fn nsec3_iterations_are_kept_in_manifest() {
        let opts = GenOptions {
            denial: Denial::nsec3("DEADBEEF", 12),
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        assert_eq!(
            zones[0].manifest_line().split('|').nth(5).unwrap(),
            "nsec3:DEADBEEF:12"
        );
    }

    #[test]
    fn rejects_unknown_parent_in_explicit_child() {
        let opts = GenOptions {
            children: vec![ChildSpec::parse("name=x,parent=nope").unwrap()],
            ..Default::default()
        };
        assert!(generate(&opts).is_err());
    }

    #[test]
    fn rejects_duplicate_ips() {
        let opts = GenOptions {
            root_ip: Some("172.40.0.11".into()),
            ip_start: 10,
            ..Default::default()
        };
        let zones = generate(&opts).unwrap();
        let mut seen = HashSet::new();
        for zone in zones {
            assert!(seen.insert(zone.ip), "IP duplicada");
        }
    }
}
