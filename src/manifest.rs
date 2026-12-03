use std::collections::HashMap;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::generator::validate_zone_set;
use crate::model::{Algorithm, BadConfig, Denial, DsMode, ZoneSpec};

pub const HEADER: &str = "# Manifiesto del arbol DNS - generado por dnssec-labgen\n\
     # nombre|zona|ip|padre|firmar|negacion|algoritmo|ds_en_padre|mal_config\n";

pub fn render_manifest(zones: &[ZoneSpec]) -> String {
    let mut out = String::from(HEADER);
    for zone in zones {
        out.push_str(&zone.manifest_line());
        out.push('\n');
    }
    out
}

pub fn render_json(zones: &[ZoneSpec], metadata: Value) -> Result<String> {
    let payload = json!({
        "metadata": metadata,
        "zones": zones,
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

pub fn parse_manifest(content: &str, source: &str) -> Result<Vec<ZoneSpec>> {
    let mut zones = Vec::new();
    for (line_no, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() != 9 {
            bail!(
                "{source}:{}: se esperaban 9 campos separados por |, se encontraron {}",
                line_no + 1,
                fields.len()
            );
        }
        let name = fields[0].trim();
        let zone_name = fields[1].trim();
        let ip = fields[2].trim();
        let parent_raw = fields[3].trim();
        let sign_raw = fields[4].trim().to_ascii_lowercase();
        let denial_raw = fields[5].trim();
        let alg_raw = fields[6].trim();
        let ds_raw = fields[7].trim();
        let bad_raw = fields[8].trim();

        if name.is_empty() || zone_name.is_empty() || ip.is_empty() {
            bail!(
                "{source}:{}: nombre, zona e IP son obligatorios",
                line_no + 1
            );
        }
        let sign = match sign_raw.as_str() {
            "yes" | "si" | "sí" => true,
            "no" => false,
            other => bail!("{source}:{}: valor firmar invalido: {other}", line_no + 1),
        };
        let algorithm = if alg_raw.eq_ignore_ascii_case("none") || alg_raw == "-" {
            None
        } else {
            Some(
                Algorithm::from_str(alg_raw)
                    .with_context(|| format!("{source}:{}: algoritmo", line_no + 1))?,
            )
        };
        let denial = Denial::from_str(denial_raw)
            .with_context(|| format!("{source}:{}: negacion", line_no + 1))?;
        let ds =
            DsMode::from_str(ds_raw).with_context(|| format!("{source}:{}: DS", line_no + 1))?;
        let bad = BadConfig::from_str(bad_raw)
            .with_context(|| format!("{source}:{}: mala configuracion", line_no + 1))?;

        zones.push(ZoneSpec {
            name: name.to_string(),
            zone: zone_name.to_string(),
            ip: ip.to_string(),
            parent: if parent_raw.is_empty() {
                None
            } else {
                Some(parent_raw.to_string())
            },
            sign,
            denial,
            algorithm,
            ds,
            bad,
        });
    }
    if zones.is_empty() {
        bail!("{source}: el manifiesto no contiene zonas");
    }
    validate_zone_set(&zones)?;
    Ok(zones)
}

pub fn render_plan(zones: &[ZoneSpec]) -> String {
    let root = match zones.iter().find(|z| z.is_root()) {
        Some(root) => root,
        None => return "sin raiz\n".to_string(),
    };
    let mut children: HashMap<&str, Vec<&ZoneSpec>> = HashMap::new();
    for zone in zones {
        if let Some(parent) = &zone.parent {
            children.entry(parent.as_str()).or_default().push(zone);
        }
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| a.zone.cmp(&b.zone));
    }

    let mut out = String::new();
    out.push_str(&format!("{}\n", describe_zone(root)));
    render_children(root, &children, "", &mut out);
    out
}

fn render_children(
    parent: &ZoneSpec,
    children: &HashMap<&str, Vec<&ZoneSpec>>,
    prefix: &str,
    out: &mut String,
) {
    let Some(list) = children.get(parent.name.as_str()) else {
        return;
    };
    let count = list.len();
    for (index, child) in list.iter().enumerate() {
        let last = index + 1 == count;
        let branch = if last { "└── " } else { "├── " };
        out.push_str(prefix);
        out.push_str(branch);
        out.push_str(&describe_zone(child));
        out.push('\n');
        let next_prefix = format!("{prefix}{}", if last { "    " } else { "│   " });
        render_children(child, children, &next_prefix, out);
    }
}

pub fn describe_zone(zone: &ZoneSpec) -> String {
    if !zone.sign {
        return format!("{} [insegura | DNSSEC=no]", zone.zone);
    }
    let alg = zone
        .algorithm
        .map(|a| a.as_str())
        .unwrap_or("sin-algoritmo");
    let mut parts = vec![format!(
        "{} [firmada | {} | {}",
        zone.zone, alg, zone.denial
    )];
    if zone.ds == DsMode::No {
        parts.push("DS ausente".to_string());
    } else if zone.ds == DsMode::Yes {
        parts.push("DS presente".to_string());
    }
    if zone.bad != BadConfig::None {
        parts.push(format!("MALA:{}", zone.bad));
    }
    format!("{}]", parts.join(" | "))
}

pub fn summary(zones: &[ZoneSpec]) -> String {
    let signed = zones.iter().filter(|z| z.sign).count();
    let unsigned = zones.len() - signed;
    let bad = zones.iter().filter(|z| z.bad != BadConfig::None).count();
    let nsec = zones
        .iter()
        .filter(|z| z.denial.kind == crate::model::DenialKind::Nsec)
        .count();
    let nsec3 = zones
        .iter()
        .filter(|z| z.denial.kind == crate::model::DenialKind::Nsec3)
        .count();
    format!(
        "{} zonas ({} firmadas, {} inseguras, {} mal configuradas); negacion: {} NSEC, {} NSEC3",
        zones.len(),
        signed,
        unsigned,
        bad,
        nsec,
        nsec3
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::GenOptions;

    #[test]
    fn manifest_roundtrip() {
        let zones = crate::generator::generate(&GenOptions::default()).unwrap();
        let text = render_manifest(&zones);
        let parsed = parse_manifest(&text, "test").unwrap();
        assert_eq!(zones, parsed);
    }

    #[test]
    fn rejects_missing_parent() {
        let text = "\
root|.|172.40.0.10||yes|nsec3:A1B2C3D4|ECDSAP256SHA256|na|none
orphan|orphan.|172.40.0.11|missing|yes|nsec|ED25519|yes|none
";
        assert!(parse_manifest(text, "test").is_err());
    }

    #[test]
    fn rejects_duplicate_ip() {
        let text = "\
root|.|172.40.0.10||yes|nsec3:A1B2C3D4|ECDSAP256SHA256|na|none
signed|signed.|172.40.0.10|root|yes|nsec3:A1B2C3D4|ECDSAP256SHA256|yes|none
";
        assert!(parse_manifest(text, "test").is_err());
    }

    #[test]
    fn plan_contains_zone_names() {
        let zones = crate::generator::generate(&GenOptions::default()).unwrap();
        let plan = render_plan(&zones);
        assert!(plan.contains("signed."));
        assert!(plan.contains("unsigned."));
    }
}
