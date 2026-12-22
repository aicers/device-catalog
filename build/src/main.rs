//! The command line of the pack build.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use device_catalog_build::{
    catalog::{Catalog, Dropped},
    convert::{convert, fetch_inputs},
    pack::{self, Pack},
    sign::{PackKey, verify},
    update::{Latest, parse_commits, update},
    version::{Version, previous_release, release_version},
};
use jiff::Timestamp;

/// The environment variable that holds the signing key.
const KEY_VARIABLE: &str = "DEVICE_CATALOG_SIGNING_KEY";
const DROPPED: &str = "dropped.jsonl";
/// Where the repositories of the fetched sources are kept by default.
const CACHE: &str = "target/sources";

#[derive(Parser)]
#[command(name = "device-catalog", about = "Builds device-catalog packs")]
struct Args {
    /// The root of the repository.
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Check the tables and the sources.
    Check,
    /// Build the pack and the list of what was left out of it.
    Build {
        /// The directory to write to.
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// The version to build. Without it, the build is untagged.
        #[arg(long, default_value_t = Version::UNTAGGED)]
        version: Version,
        /// The pack of the previous release, to compare with.
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Where to keep the repositories of the sources fetched at their
        /// pinned commits.
        #[arg(long, default_value = CACHE)]
        cache: PathBuf,
    },
    /// Move the sources to their latest versions where that changes what
    /// the build reads, and print the files written, one to a line.
    Update {
        /// The directory the IEEE lists were downloaded to.
        #[arg(long)]
        ieee: PathBuf,
        /// The directory the products of endoflife.date were downloaded to.
        #[arg(long)]
        endoflife: PathBuf,
        /// The day the lists and products were downloaded, YYYY-MM-DD.
        #[arg(long)]
        date: String,
        /// The latest commit of a fetched source, as name=commit.
        #[arg(long = "commit")]
        commits: Vec<String>,
        /// Where to write the summary for the pull request, when anything
        /// changed.
        #[arg(long)]
        summary: PathBuf,
        /// Where to keep the repositories of the fetched sources.
        #[arg(long, default_value = CACHE)]
        cache: PathBuf,
        /// The checkout to write the updated sources into and build the
        /// updated pack from: the branch of the open update pull request.
        /// The files printed are relative to it. Without it, --repo.
        #[arg(long)]
        into: Option<PathBuf>,
    },
    /// Print the highest release, or nothing when there is none.
    PreviousRelease {
        /// A file with the tag of each published release, one to a line.
        #[arg(long)]
        releases: PathBuf,
        /// Only look below this version.
        #[arg(long)]
        before: Option<Version>,
    },
    /// Print the version a tag releases, or fail if it must not be one.
    ReleaseVersion {
        /// The tag.
        #[arg(long)]
        tag: String,
        /// A file with the tag of each published release, one to a line.
        #[arg(long)]
        releases: PathBuf,
    },
    /// Write the signature of a pack beside it, with the key in
    /// DEVICE_CATALOG_SIGNING_KEY.
    Sign {
        /// The pack file.
        pack: PathBuf,
    },
}

fn main() -> Result<()> {
    let Args { repo, command } = Args::parse();
    match command {
        Action::Check => {
            Catalog::load(&repo)?;
        }
        Action::Build {
            out,
            version,
            previous,
            cache,
        } => build(&repo, &out, &cache, version, previous.as_deref())?,
        Action::Update {
            ieee,
            endoflife,
            date,
            commits,
            summary,
            cache,
            into,
        } => {
            let latest = Latest {
                ieee: Some(ieee),
                endoflife: Some(endoflife),
                date,
                commits: parse_commits(&commits)?,
            };
            let into = into.as_deref().unwrap_or(&repo);
            if let Some(updated) = update(&repo, into, &cache, &latest)? {
                write(&summary, updated.summary.as_bytes())?;
                for path in updated.paths {
                    println!("{path}");
                }
            }
        }
        Action::PreviousRelease { releases, before } => {
            if let Some(version) = previous_release(read_text(&releases)?.lines(), before) {
                println!("{version}");
            }
        }
        Action::ReleaseVersion { tag, releases } => {
            println!("{}", release_version(&tag, read_text(&releases)?.lines())?);
        }
        Action::Sign { pack } => sign(&pack)?,
    }
    Ok(())
}

fn build(
    repo: &Path,
    out: &Path,
    cache: &Path,
    version: Version,
    previous: Option<&Path>,
) -> Result<()> {
    let previous = previous
        .map(|path| Pack::read(&read(path)?).with_context(|| format!("reading {}", path.display())))
        .transpose()?;
    let catalog = Catalog::load(repo)?;
    let conversion = convert(&catalog, &fetch_inputs(&catalog, cache)?)?;
    let built = pack::build(
        &catalog,
        conversion,
        version,
        commit_time(repo)?,
        previous.as_ref(),
    )?;

    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let dropped = out.join(DROPPED);
    write(&dropped, &Dropped::to_jsonl(&built.dropped)?)?;
    let pack = out.join(version.pack_name());
    write(&pack, &built.pack)?;
    println!("{}", pack.display());
    Ok(())
}

/// Returns the committer time of the commit that is checked out.
fn commit_time(repo: &Path) -> Result<Timestamp> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["show", "--no-patch", "--format=%ct", "HEAD"])
        .output()
        .context("running git")?;
    ensure!(
        output.status.success(),
        "git could not read the commit time: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let seconds = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .context("reading the commit time")?;
    Timestamp::from_second(seconds).context("reading the commit time")
}

fn sign(path: &Path) -> Result<()> {
    let key = env::var(KEY_VARIABLE).unwrap_or_default();
    ensure!(!key.is_empty(), "{KEY_VARIABLE} is not set");
    let key = PackKey::from_base64(&key).with_context(|| format!("reading {KEY_VARIABLE}"))?;

    let pack = read(path)?;
    let sig = key.sign(&pack);
    verify(&key.verifying_key(), &pack, &sig).context("checking the new signature")?;
    let mut sig_path = path.as_os_str().to_owned();
    sig_path.push(".sig");
    write(Path::new(&sig_path), sig.as_bytes())
}

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn read_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Writes a file so that it is never there half-written.
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    fs::write(&partial, bytes)
        .and_then(|()| fs::rename(&partial, path))
        .with_context(|| format!("writing {}", path.display()))
}
