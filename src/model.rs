use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    Rsasha1,
    Rsasha256,
    Rsasha512,
    EcdsaP256,
    EcdsaP384,
    Ed25519,
    Ed448,
}

impl Algorithm {
    pub const ALL: [Algorithm; 7] = [
        Algorithm::EcdsaP256,
        Algorithm::EcdsaP384,
        Algorithm::Ed25519,
        Algorithm::Ed448,
        Algorithm::Rsasha256,
        Algorithm::Rsasha512,
        Algorithm::Rsasha1,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Rsasha1 => "RSASHA1",
            Algorithm::Rsasha256 => "RSASHA256",
            Algorithm::Rsasha512 => "RSASHA512",
            Algorithm::EcdsaP256 => "ECDSAP256SHA256",
            Algorithm::EcdsaP384 => "ECDSAP384SHA384",
            Algorithm::Ed25519 => "ED25519",
            Algorithm::Ed448 => "ED448",
        }
    }

    pub fn number(self) -> u8 {
        match self {
            Algorithm::Rsasha1 => 5,
            Algorithm::Rsasha256 => 8,
            Algorithm::Rsasha512 => 10,
            Algorithm::EcdsaP256 => 13,
            Algorithm::EcdsaP384 => 14,
            Algorithm::Ed25519 => 15,
            Algorithm::Ed448 => 16,
        }
    }

    pub fn authorized(self) -> bool {
        !matches!(self, Algorithm::Rsasha1)
    }

    pub fn family(self) -> &'static str {
        match self {
            Algorithm::Rsasha1 | Algorithm::Rsasha256 | Algorithm::Rsasha512 => "RSA",
            Algorithm::EcdsaP256 | Algorithm::EcdsaP384 => "CURVA/ECDSA",
            Algorithm::Ed25519 | Algorithm::Ed448 => "CURVA/EdDSA",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let raw = value.trim();
        let normalized = raw.replace(['-', '_', ' '], "").to_ascii_uppercase();
        let alg = match normalized.as_str() {
            "RSASHA1" | "5" => Algorithm::Rsasha1,
            "RSASHA256" | "8" => Algorithm::Rsasha256,
            "RSASHA512" | "10" => Algorithm::Rsasha512,
            "ECDSAP256SHA256" | "ECDSAP256" | "ECDSA256" | "P256" | "13" => Algorithm::EcdsaP256,
            "ECDSAP384SHA384" | "ECDSAP384" | "ECDSA384" | "P384" | "14" => Algorithm::EcdsaP384,
            "ED25519" | "EDDSA25519" | "15" => Algorithm::Ed25519,
            "ED448" | "EDDSA448" | "16" => Algorithm::Ed448,
            _ => bail!("algoritmo DNSSEC no soportado: {value}"),
        };
        Ok(alg)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenialKind {
    None,
    Nsec,
    Nsec3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denial {
    pub kind: DenialKind,
    pub salt: Option<String>,
    pub iterations: u16,
}

impl Denial {
    pub fn none() -> Self {
        Self {
            kind: DenialKind::None,
            salt: None,
            iterations: 0,
        }
    }

    pub fn nsec() -> Self {
        Self {
            kind: DenialKind::Nsec,
            salt: None,
            iterations: 0,
        }
    }

    pub fn nsec3(salt: impl Into<String>, iterations: u16) -> Self {
        let salt = salt.into();
        let salt = if salt == "-" {
            salt
        } else {
            salt.to_ascii_uppercase()
        };
        Self {
            kind: DenialKind::Nsec3,
            salt: Some(salt),
            iterations,
        }
    }

    pub fn to_manifest(&self) -> String {
        match self.kind {
            DenialKind::None => "none".to_string(),
            DenialKind::Nsec => "nsec".to_string(),
            DenialKind::Nsec3 => {
                let salt = self.salt.clone().unwrap_or_else(|| "-".to_string());
                if self.iterations == 0 {
                    format!("nsec3:{salt}")
                } else {
                    format!("nsec3:{salt}:{}", self.iterations)
                }
            }
        }
    }
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_manifest())
    }
}

impl FromStr for Denial {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let raw = value.trim().to_ascii_lowercase();
        if raw == "none" || raw == "no" || raw == "sin" || raw == "-" {
            return Ok(Denial::none());
        }
        if raw == "nsec" {
            return Ok(Denial::nsec());
        }
        if let Some(rest) = raw.strip_prefix("nsec3:") {
            let mut parts = rest.split(':');
            let salt = parts.next().unwrap_or("-").to_string();
            let iterations = match parts.next() {
                Some(it) => it.parse::<u16>()?,
                None => 0,
            };
            validate_salt(&salt)?;
            return Ok(Denial::nsec3(salt, iterations));
        }
        if raw == "nsec3" {
            return Ok(Denial::nsec3("A1B2C3D4", 0));
        }
        bail!("modo de negacion no soportado (use none, nsec, nsec3:SALT[:ITER]): {value}")
    }
}

pub fn validate_salt(salt: &str) -> Result<()> {
    if salt == "-" || salt.is_empty() {
        return Ok(());
    }
    if !salt.len().is_multiple_of(2) {
        bail!("el salt NSEC3 debe tener una cantidad par de digitos hexadecimales: {salt}");
    }
    if !salt.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("el salt NSEC3 solo admite hexadecimal: {salt}");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DsMode {
    Na,
    Yes,
    No,
}

impl DsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DsMode::Na => "na",
            DsMode::Yes => "yes",
            DsMode::No => "no",
        }
    }
}

impl fmt::Display for DsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DsMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "na" | "n/a" | "-" => Ok(DsMode::Na),
            "yes" | "si" | "sí" | "true" | "1" => Ok(DsMode::Yes),
            "no" | "false" | "0" | "insecure" => Ok(DsMode::No),
            _ => bail!("valor DS invalido (use na, yes o no): {value}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BadConfig {
    None,
    Expired,
    Future,
    BadAlg,
    NoDs,
    BadDs,
    Tamper,
}

impl BadConfig {
    pub const ALL: [BadConfig; 6] = [
        BadConfig::Expired,
        BadConfig::Future,
        BadConfig::BadAlg,
        BadConfig::NoDs,
        BadConfig::BadDs,
        BadConfig::Tamper,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BadConfig::None => "none",
            BadConfig::Expired => "expired",
            BadConfig::Future => "future",
            BadConfig::BadAlg => "alg",
            BadConfig::NoDs => "nods",
            BadConfig::BadDs => "badds",
            BadConfig::Tamper => "tamper",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            BadConfig::None => "sin mala configuracion",
            BadConfig::Expired => "RRSIG con fechas vencidas (bogus)",
            BadConfig::Future => "RRSIG con inicio futuro (bogus)",
            BadConfig::BadAlg => "algoritmo no autorizado (RSASHA1 por defecto)",
            BadConfig::NoDs => "zona firmada sin DS en el padre (insegura)",
            BadConfig::BadDs => "DS del padre no coincide con el DNSKEY (bogus)",
            BadConfig::Tamper => "datos alterados despues de firmar (RRSIG invalida)",
        }
    }
}

impl fmt::Display for BadConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BadConfig {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let v = value.trim().to_ascii_lowercase();
        let bad = match v.as_str() {
            "none" | "" | "no" | "ok" | "normal" => BadConfig::None,
            "expired" | "caduca" | "caducada" | "vencida" | "vencidas" => BadConfig::Expired,
            "future" | "futura" | "futuras" | "notyet" => BadConfig::Future,
            "alg" | "badalg" | "algoritmo" | "algo" => BadConfig::BadAlg,
            "nods" | "nodds" | "sinds" | "missingds" => BadConfig::NoDs,
            "badds" | "dsfalso" | "dsmalo" => BadConfig::BadDs,
            "tamper" | "manipulada" | "badsig" | "firma" => BadConfig::Tamper,
            _ => bail!("mala configuracion no soportada: {value}"),
        };
        Ok(bad)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSpec {
    pub name: String,
    pub zone: String,
    pub ip: String,
    pub parent: Option<String>,
    pub sign: bool,
    pub denial: Denial,
    pub algorithm: Option<Algorithm>,
    pub ds: DsMode,
    pub bad: BadConfig,
}

impl ZoneSpec {
    pub fn is_root(&self) -> bool {
        self.parent.is_none()
    }

    pub fn manifest_line(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.name,
            self.zone,
            self.ip,
            self.parent.clone().unwrap_or_default(),
            if self.sign { "yes" } else { "no" },
            self.denial.to_manifest(),
            self.algorithm.map(|a| a.as_str()).unwrap_or("none"),
            self.ds.as_str(),
            self.bad.as_str(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithms_roundtrip() {
        for alg in Algorithm::ALL {
            assert_eq!(Algorithm::from_str(alg.as_str()).unwrap(), alg);
            assert_eq!(Algorithm::from_str(&alg.number().to_string()).unwrap(), alg);
        }
    }

    #[test]
    fn denial_parsing_and_formatting() {
        assert_eq!(Denial::from_str("nsec").unwrap().to_manifest(), "nsec");
        assert_eq!(Denial::from_str("none").unwrap().to_manifest(), "none");
        assert_eq!(
            Denial::from_str("nsec3:DEADBEEF:12").unwrap().to_manifest(),
            "nsec3:DEADBEEF:12"
        );
        assert!(Denial::from_str("nsec3:XYZ").is_err());
    }

    #[test]
    fn bad_config_aliases() {
        assert_eq!(BadConfig::from_str("badds").unwrap(), BadConfig::BadDs);
        assert_eq!(BadConfig::from_str("nodds").unwrap(), BadConfig::NoDs);
        assert_eq!(BadConfig::from_str("caducada").unwrap(), BadConfig::Expired);
        assert!(BadConfig::from_str("inventada").is_err());
    }
}
