mod generator;
mod manifest;
mod model;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;

use crate::generator::{ChildSpec, GenOptions, Preset};
use crate::manifest::{parse_manifest, render_json, render_manifest, render_plan, summary};
use crate::model::{Algorithm, BadConfig, Denial};

#[derive(Debug, Parser)]
#[command(
    name = "dnssec-labgen",
    version,
    about = "Generador de arboles DNS/DNSSEC para el laboratorio",
    long_about = "Genera manifiestos lab.conf (y opcionalmente construye el laboratorio BIND) \
                  con cantidad variable de dominios, algoritmos DNSSEC, NSEC/NSEC3, DS y \
                  configuraciones erroneas intencionales."
)]
struct Cli {
    #[command(subcommand)]
    command: CliCommand,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum CliCommand {
    /// Genera un manifiesto lab.conf o un arbol JSON
    Generate(GenerateArgs),
    /// Muestra algoritmos, negaciones, malas configuraciones y presets
    Options,
    /// Valida un manifiesto lab.conf existente
    Validate {
        /// Ruta del manifiesto
        file: PathBuf,
    },
    /// Muestra el arbol y la cadena de confianza de un manifiesto
    Plan {
        /// Ruta del manifiesto
        file: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Manifest,
    Json,
}

#[derive(Debug, Args)]
struct GenerateArgs {
    /// Numero total de dominios hijos a repartir entre los TLD
    #[arg(long, value_name = "N")]
    domains: Option<usize>,

    /// Hijos por TLD cuando no se usa --domains
    #[arg(long, default_value_t = 3, value_name = "N")]
    children_per_tld: usize,

    /// TLDs firmados (separados por coma)
    #[arg(long, default_value = "signed,test", value_name = "LISTA")]
    signed_tlds: String,

    /// TLDs no firmados (separados por coma)
    #[arg(long, default_value = "unsigned", value_name = "LISTA")]
    unsigned_tlds: String,

    /// Hijos firmados dentro de cada TLD firmado normal
    #[arg(long, default_value_t = 2, value_name = "N")]
    signed_children: usize,

    /// Algoritmo por defecto para zonas firmadas
    #[arg(long, default_value = "ECDSAP256SHA256", value_name = "ALG")]
    algorithm: String,

    /// Lista de algoritmos a rotar, por ejemplo ECDSAP256SHA256,ED25519,RSASHA256
    #[arg(long, value_name = "LISTA")]
    algorithms: Option<String>,

    /// Modo de negacion por defecto (none, nsec, nsec3:SALT[:ITER])
    #[arg(long, default_value = "nsec3:A1B2C3D4", value_name = "MODO")]
    denial: String,

    /// Lista de modos de negacion a rotar
    #[arg(long, value_name = "LISTA")]
    denials: Option<String>,

    /// Malas configuraciones a aplicar en el TLD test (o all)
    #[arg(long, default_value = "expired,alg,nods", value_name = "LISTA")]
    bad_configs: String,

    /// Algoritmo usado por bad=alg
    #[arg(long, default_value = "RSASHA1", value_name = "ALG")]
    bad_algorithm: String,

    /// Prefijo IPv4 de tres octetos, por ejemplo 172.40.0
    #[arg(long, default_value = "172.40.0", value_name = "PREFIJO")]
    ip_prefix: String,

    /// Ultimo octeto inicial para asignar IPs automaticamente
    #[arg(long, default_value_t = 10, value_name = "N")]
    ip_start: u8,

    /// IP fija para la raiz (por defecto se asigna automaticamente)
    #[arg(long, value_name = "IP")]
    root_ip: Option<String>,

    /// Prefijo para los nombres de directorio de los hijos
    #[arg(long, default_value = "", value_name = "PREFIJO")]
    name_prefix: String,

    /// Hijo explicito: name=,parent=,signed=,alg=,denial=,ds=,bad=,ip=
    #[arg(long = "child", value_name = "SPEC")]
    children: Vec<String>,

    /// Genera una matriz con todos los algoritmos, negaciones y malas configuraciones
    #[arg(long)]
    all_options: bool,

    /// Preset: basic, activity3 o full
    #[arg(long, value_name = "PRESET")]
    preset: Option<String>,

    /// Archivo de salida (use - para stdout)
    #[arg(short, long, default_value = "lab.conf", value_name = "RUTA")]
    out: PathBuf,

    /// Formato de salida
    #[arg(long, value_enum, default_value_t = OutputFormat::Manifest)]
    format: OutputFormat,

    /// Sobrescribe el archivo de salida si ya existe
    #[arg(long)]
    force: bool,

    /// Directorio del laboratorio que contiene dnssec-lab.sh
    #[arg(long, value_name = "DIR")]
    lab_dir: Option<PathBuf>,

    /// Aplica el manifiesto ejecutando dnssec-lab.sh build en --lab-dir
    #[arg(long)]
    apply: bool,

    /// No escribe archivos ni ejecuta comandos; solo muestra el plan
    #[arg(long)]
    dry_run: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        CliCommand::Generate(args) => generate(args),
        CliCommand::Options => {
            print_options();
            Ok(())
        }
        CliCommand::Validate { file } => {
            let zones = read_manifest(&file)?;
            println!("{}", summary(&zones));
            println!("manifiesto valido: {}", file.display());
            Ok(())
        }
        CliCommand::Plan { file } => {
            let zones = read_manifest(&file)?;
            print!("{}", render_plan(&zones));
            Ok(())
        }
    }
}

fn generate(args: GenerateArgs) -> Result<()> {
    if args.apply && matches!(args.format, OutputFormat::Json) {
        bail!("--apply requiere --format manifest: dnssec-lab.sh build lee lab.conf");
    }
    let opts = build_options(&args)?;
    let zones = generator::generate(&opts)?;
    let metadata = json!({
        "generator": "dnssec-labgen",
        "version": env!("CARGO_PKG_VERSION"),
        "preset": args.preset.clone(),
        "domains": args.domains,
        "children_per_tld": args.children_per_tld,
        "signed_tlds": split_list(&args.signed_tlds),
        "unsigned_tlds": split_list(&args.unsigned_tlds),
        "bad_configs": split_list(&args.bad_configs),
        "all_options": args.all_options,
        "summary": summary(&zones),
    });
    let rendered = match args.format {
        OutputFormat::Manifest => render_manifest(&zones),
        OutputFormat::Json => render_json(&zones, metadata)?,
    };

    if args.dry_run {
        eprintln!("DRY-RUN: no se escriben archivos");
        eprintln!("--- manifiesto propuesto ---");
        print!("{rendered}");
        if args.apply {
            let lab_dir = args
                .lab_dir
                .as_ref()
                .context("--apply requiere --lab-dir")?;
            eprintln!(
                "DRY-RUN: se ejecutaria {} build",
                lab_dir.join("dnssec-lab.sh").display()
            );
        }
        return Ok(());
    }

    let target = target_path(&args)?;
    if target.as_os_str() != "-" {
        if target.exists() && !args.force {
            bail!(
                "el archivo {} ya existe; use --force para sobrescribirlo",
                target.display()
            );
        }
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("no se pudo crear {}", parent.display()))?;
        }
        fs::write(&target, rendered)
            .with_context(|| format!("no se pudo escribir {}", target.display()))?;
        eprintln!("manifiesto escrito: {}", target.display());
        eprintln!("{}", summary(&zones));
    } else {
        print!("{rendered}");
    }

    if args.apply {
        let lab_dir = args
            .lab_dir
            .as_ref()
            .context("--apply requiere --lab-dir")?;
        let lab_manifest = lab_dir.join("lab.conf");
        if target != lab_manifest {
            fs::write(&lab_manifest, render_manifest(&zones))
                .with_context(|| format!("no se pudo escribir {}", lab_manifest.display()))?;
            eprintln!(
                "manifiesto del laboratorio actualizado: {}",
                lab_manifest.display()
            );
        }
        apply_lab(lab_dir)?;
    } else if args.lab_dir.is_some() {
        eprintln!("nota: --lab-dir se ignora sin --apply");
    }

    Ok(())
}

fn target_path(args: &GenerateArgs) -> Result<PathBuf> {
    if args.apply {
        let lab_dir = args
            .lab_dir
            .as_ref()
            .context("--apply requiere --lab-dir")?;
        if args.out.as_os_str() == "lab.conf" {
            return Ok(lab_dir.join("lab.conf"));
        }
    }
    Ok(args.out.clone())
}

fn apply_lab(lab_dir: &Path) -> Result<()> {
    let script = lab_dir.join("dnssec-lab.sh");
    if !script.exists() {
        bail!(
            "no se encontro {}; use --lab-dir apuntando al laboratorio",
            script.display()
        );
    }
    let status = Command::new(&script)
        .arg("build")
        .current_dir(lab_dir)
        .status()
        .with_context(|| format!("no se pudo ejecutar {}", script.display()))?;
    if !status.success() {
        bail!("dnssec-lab.sh build termino con error: {status}");
    }
    eprintln!("laboratorio reconstruido en {}", lab_dir.display());
    Ok(())
}

fn build_options(args: &GenerateArgs) -> Result<GenOptions> {
    let preset = match &args.preset {
        Some(value) => Some(Preset::from_str(value)?),
        None => None,
    };
    let algorithm = Algorithm::from_str(&args.algorithm)?;
    let denial = Denial::from_str(&args.denial)?;
    let bad_algorithm = Algorithm::from_str(&args.bad_algorithm)?;
    let algorithms = match &args.algorithms {
        Some(list) if !list.trim().is_empty() => parse_algorithms(list)?,
        _ => Vec::new(),
    };
    let denials = match &args.denials {
        Some(list) if !list.trim().is_empty() => parse_denials(list)?,
        _ => Vec::new(),
    };
    let bad_configs = parse_bad_configs(&args.bad_configs)?;
    let children = args
        .children
        .iter()
        .map(|spec| ChildSpec::parse(spec))
        .collect::<Result<Vec<_>>>()?;

    let mut preset = preset;
    if args.all_options {
        preset = Some(Preset::Full);
    }

    Ok(GenOptions {
        preset,
        domains: args.domains,
        children_per_tld: args.children_per_tld,
        signed_tlds: split_list(&args.signed_tlds),
        unsigned_tlds: split_list(&args.unsigned_tlds),
        signed_children: args.signed_children,
        algorithm,
        algorithms,
        denial,
        denials,
        bad_configs,
        bad_algorithm,
        ip_prefix: args.ip_prefix.clone(),
        ip_start: args.ip_start,
        root_ip: args.root_ip.clone(),
        name_prefix: args.name_prefix.clone(),
        children,
        all_options: args.all_options,
    })
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_algorithms(list: &str) -> Result<Vec<Algorithm>> {
    if list.trim().eq_ignore_ascii_case("all") || list.trim().eq_ignore_ascii_case("todas") {
        return Ok(Algorithm::ALL.to_vec());
    }
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Algorithm::from_str)
        .collect()
}

fn parse_denials(list: &str) -> Result<Vec<Denial>> {
    if list.trim().eq_ignore_ascii_case("all") || list.trim().eq_ignore_ascii_case("todas") {
        return Ok(vec![
            Denial::nsec3("A1B2C3D4", 0),
            Denial::nsec(),
            Denial::nsec3("B2C3D4E5", 0),
        ]);
    }
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Denial::from_str)
        .collect()
}

fn parse_bad_configs(list: &str) -> Result<Vec<BadConfig>> {
    let trimmed = list.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("ninguna")
    {
        return Ok(Vec::new());
    }
    if trimmed.eq_ignore_ascii_case("all")
        || trimmed.eq_ignore_ascii_case("todas")
        || trimmed.eq_ignore_ascii_case("todas-las-opciones")
    {
        return Ok(BadConfig::ALL.to_vec());
    }
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(BadConfig::from_str)
        .collect()
}

fn read_manifest(path: &Path) -> Result<Vec<model::ZoneSpec>> {
    let content =
        fs::read_to_string(path).with_context(|| format!("no se pudo leer {}", path.display()))?;
    parse_manifest(&content, &path.display().to_string())
}

fn print_options() {
    println!("Algoritmos DNSSEC soportados:");
    for alg in Algorithm::ALL {
        let policy = if alg.authorized() {
            "autorizado"
        } else {
            "obsoleto/no autorizado por RFC 8624"
        };
        println!(
            "  {:<16} numero={:<2} familia={:<10} {}",
            alg.as_str(),
            alg.number(),
            alg.family(),
            policy
        );
    }
    println!();
    println!("Modos de negacion:");
    println!("  none                sin DNSSEC (zona insegura)");
    println!("  nsec                NSEC; permite zone walking");
    println!("  nsec3:SALT[:ITER]   NSEC3; salt hexadecimal y iteraciones opcionales");
    println!("  all                 rota NSEC3, NSEC y NSEC3 con otro salt");
    println!();
    println!("Malas configuraciones intencionales:");
    for bad in BadConfig::ALL {
        println!("  {:<10} {}", bad.as_str(), bad.description());
    }
    println!();
    println!("Presets:");
    println!("  basic       arbol simple con los TLD indicados");
    println!("  activity3   reproduce el laboratorio de la Actividad 3 v2 (15 zonas)");
    println!("  full        matriz con todos los algoritmos, negaciones y malas configuraciones");
    println!();
    println!("Ejemplos:");
    println!("  dnssec-labgen generate --domains 12 --out lab.conf");
    println!("  dnssec-labgen generate --signed-tlds signed --unsigned-tlds unsigned \\");
    println!("      --children-per-tld 4 --algorithms ECDSAP256SHA256,ED25519,RSASHA256 \\");
    println!(
        "      --denials nsec3:A1B2C3D4,nsec --bad-configs expired,future,alg,nods,badds,tamper \\"
    );
    println!("      --out lab.conf --force");
    println!("  dnssec-labgen generate --preset activity3 --lab-dir ~/dnssec-lab --apply --force");
    println!("  dnssec-labgen generate --all-options --format json --out full.json --force");
    println!("  dnssec-labgen plan lab.conf");
    println!("  dnssec-labgen validate lab.conf");
    println!();
    println!("Sintaxis de --child:");
    println!(
        "  --child name=alpha,parent=signed,signed=yes,alg=ED25519,denial=nsec3:DEADBEEF,ds=yes,bad=none,ip=172.40.0.70"
    );
}
