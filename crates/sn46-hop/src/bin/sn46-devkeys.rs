//! `sn46-devkeys <dir> [--house https://host:port] [--provider name]... [--version N]
//!  [--miner <hotkey ss58>:<uid>[@<endpoint>]]... [--routers N]`: with one `--miner` the one proxy
//!  is listed as that miner's, with several each miner's proxy at its own endpoint; with `--routers
//! N` (2 to 8) routers 2..N get their own trust directory `router-<i>/`  (instance i, its own seed
//! and delegation, the same root, issuer and revocations).
//!
//! Writes a throwaway trust setup for the local stack and the build steps before the control plane
//! exists (P1 item 13): fresh random seeds for a test root, an issuer, a router and the control
//! plane; the issuer, router and control delegations; a signed, empty revocation list; and a
//! snapshot listing only the `house` proxy, signed by the control key. Dev builds only (the `dev`
//! feature); a release build has no such binary. Every file is mode 600 in a mode-700 directory,
//! and existing files are never overwritten.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use sn46_hop::kit::{House, Kit, Seeds, sample_os};
use sn46_types::ids::{Provider, UnixSecs};

/// What went wrong, said once on stderr.
#[derive(Debug)]
enum Failed {
    Usage(&'static str),
    Io(io::Error),
    Kit(sn46_hop::kit::KitError),
    Key(sn46_hop::crypto::KeyError),
}

struct Args {
    dir: PathBuf,
    house: String,
    providers: Vec<Provider>,
    miners: Vec<(sn46_types::ids::Hotkey, sn46_types::ids::Uid, Option<String>)>,
    version: u64,
    routers: u16,
}

/// Most routers one dev kit sets up.
const ROUTERS_MAX: u16 = 8;

fn args() -> Result<Args, Failed> {
    let mut it = std::env::args().skip(1);
    let dir = it.next().ok_or(Failed::Usage("a directory"))?;
    let mut out = Args {
        dir: PathBuf::from(dir),
        house: "https://house.local:8443".to_owned(),
        providers: Vec::new(),
        miners: Vec::new(),
        version: 1,
        routers: 1,
    };
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(Failed::Usage("a value after every flag"))?;
        match flag.as_str() {
            "--house" => out.house = value,
            "--provider" => {
                out.providers
                    .push(Provider::parse(&value).ok_or(Failed::Usage("a known provider"))?);
            }
            "--version" => out.version = value.parse().map_err(|_| Failed::Usage("a number"))?,
            "--miner" => {
                let (who, endpoint) = match value.split_once('@') {
                    Some((who, at)) => (who, Some(at.to_owned())),
                    None => (value.as_str(), None),
                };
                let (hotkey, uid) = who.split_once(':').ok_or(Failed::Usage("hotkey:uid"))?;
                let hotkey = hotkey.parse().map_err(|_| Failed::Usage("an ss58 hotkey"))?;
                let uid = uid.parse().map_err(|_| Failed::Usage("a uid"))?;
                if out.miners.len() >= usize::from(ROUTERS_MAX) {
                    return Err(Failed::Usage("at most 8 --miner"));
                }
                out.miners.push((hotkey, sn46_types::ids::Uid::new(uid), endpoint));
            }
            "--routers" => {
                out.routers = value.parse().map_err(|_| Failed::Usage("a number"))?;
                if !(1..=ROUTERS_MAX).contains(&out.routers) {
                    return Err(Failed::Usage("--routers 1 to 8"));
                }
            }
            _ => return Err(Failed::Usage("--house, --provider, --version, --miner or --routers")),
        }
    }
    if out.providers.is_empty() {
        out.providers.push(Provider::Surplus);
    }
    debug_assert!(!out.providers.is_empty());
    Ok(out)
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), Failed> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))
        .map_err(Failed::Io)?;
    file.write_all(bytes).map_err(Failed::Io)
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2).saturating_add(1));
    for b in bytes {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out.push(b'\n');
    debug_assert_eq!(out.len(), bytes.len().saturating_mul(2).saturating_add(1));
    out
}

fn run() -> Result<(), Failed> {
    let args = args()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let now = UnixSecs::new(u32::try_from(now).unwrap_or(u32::MAX));
    let seeds = Seeds::random().map_err(Failed::Key)?;
    let kit = Kit::new(&seeds, now).map_err(Failed::Kit)?;
    let listing = House {
        version: args.version,
        now,
        endpoint: &args.house,
        providers: &args.providers,
        os: sample_os(0),
        image: [0; 32],
    };
    let snapshot = match args.miners.as_slice() {
        [] => kit.house_snapshot(&listing),
        [(hotkey, uid, None)] => kit.miner_snapshot(&listing, *hotkey, *uid),
        many => {
            let list: Vec<_> = many
                .iter()
                .map(|(hotkey, uid, at)| (*hotkey, *uid, at.as_deref().unwrap_or(&args.house)))
                .collect();
            kit.miners_snapshot(&listing, &list)
        }
    }
    .map_err(Failed::Kit)?;
    fs::create_dir_all(&args.dir).map_err(Failed::Io)?;
    fs::set_permissions(&args.dir, fs::Permissions::from_mode(0o700)).map_err(Failed::Io)?;
    let d = args.dir.as_path();
    for (name, seed) in [
        ("root", seeds.root),
        ("issuer", seeds.issuer),
        ("router", seeds.router),
        ("control", seeds.control),
    ] {
        write_new(d, &format!("{name}.seed"), &seed)?;
    }
    write_new(d, "root.pub", &hex(&kit.root_public()))?;
    for (name, link) in [("issuer", kit.issuer), ("router", kit.router), ("control", kit.control)] {
        let mut bytes = link.delegation.to_bytes().to_vec();
        bytes.extend_from_slice(&link.signature);
        write_new(d, &format!("{name}.delegation"), &bytes)?;
    }
    let mut revocations = kit.revocations.list.to_bytes();
    revocations.extend_from_slice(&kit.revocations.signature);
    write_new(d, "revocations.bin", &revocations)?;
    for instance in 2..=args.routers {
        write_router(d, &kit, instance, &revocations, now)?;
    }
    let wire = snapshot.to_bytes();
    debug_assert_eq!(sn46_hop::signed::SignedSnapshot::from_bytes(&wire).as_ref(), Ok(&snapshot));
    write_new(d, "snapshot.bin", &wire)?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "dev trust kit written to {} (root {})",
        d.display(),
        String::from_utf8_lossy(&hex(&kit.root_public())).trim()
    )
    .map_err(Failed::Io)
}

/// Router `instance`'s own trust directory beside the kit's.
fn write_router(
    d: &Path,
    kit: &Kit,
    instance: u16,
    revocations: &[u8],
    now: UnixSecs,
) -> Result<(), Failed> {
    let seed = Seeds::random().map_err(Failed::Key)?.router;
    let link = kit
        .another_router(sn46_types::ids::RouterInstance::new(instance), &seed, now)
        .map_err(Failed::Kit)?;
    let dir = d.join(format!("router-{instance}"));
    fs::create_dir(&dir).map_err(Failed::Io)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(Failed::Io)?;
    write_new(&dir, "router.seed", &seed)?;
    let mut bytes = link.delegation.to_bytes().to_vec();
    bytes.extend_from_slice(&link.signature);
    write_new(&dir, "router.delegation", &bytes)?;
    write_new(&dir, "root.pub", &hex(&kit.root_public()))?;
    let mut issuer = kit.issuer.delegation.to_bytes().to_vec();
    issuer.extend_from_slice(&kit.issuer.signature);
    write_new(&dir, "issuer.delegation", &issuer)?;
    write_new(&dir, "revocations.bin", revocations)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            let mut err = io::stderr().lock();
            let _ = match failed {
                Failed::Usage(what) => writeln!(
                    err,
                    "usage: sn46-devkeys <dir> [--house URL] [--provider name]... [--version N]: \
                     needs {what}"
                ),
                Failed::Io(e) => writeln!(err, "sn46-devkeys: {e}"),
                Failed::Kit(e) => writeln!(err, "sn46-devkeys: {e}"),
                Failed::Key(e) => writeln!(err, "sn46-devkeys: {e}"),
            };
            ExitCode::FAILURE
        }
    }
}
