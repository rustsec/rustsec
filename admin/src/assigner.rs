//! RustSec Advisory DB tool to assign ids

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, LineWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, anyhow};
use clap::Parser;
use rustsec::{
    Advisory, Collection,
    advisory::{IdKind, Parts},
};

use crate::{Map, terminal::status_ok};

/// `rustsec-admin assign-id` subcommand
#[derive(Debug, Default, Parser)]
pub(crate) struct AssignIdCmd {
    #[arg(long = "github-actions-output")]
    github_action_output: bool,
    /// Path to the advisory database
    #[arg(
        num_args = 1..,
        help = "filesystem path to the RustSec advisory DB git repo"
    )]
    path: Vec<PathBuf>,
}

impl AssignIdCmd {
    pub(crate) fn run(&self) -> anyhow::Result<()> {
        let repo_path = match self.path.len() {
            0 => Path::new("."),
            1 => self.path[0].as_path(),
            _ => unreachable!(),
        };
        let output_mode = if self.github_action_output {
            OutputMode::GithubAction
        } else {
            OutputMode::HumanReadable
        };

        assign_ids(repo_path, output_mode)
    }
}

/// What sort of output should be generated on stdout.
#[derive(PartialEq, Eq, Clone, Copy)]
enum OutputMode {
    /// Normal human readable logging
    HumanReadable,
    /// Output designed for use in the github action that runs this in prod
    GithubAction,
}

/// assign ids to advisories in a particular repo_path
fn assign_ids(repo_path: &Path, output_mode: OutputMode) -> anyhow::Result<()> {
    let db = rustsec::Database::open(repo_path).with_context(|| {
        format!(
            "couldn't open advisory DB repo from {}",
            repo_path.display()
        )
    })?;

    let advisories = db.iter();

    // Ensure we're parsing some advisories
    if advisories.len() == 0 {
        return Err(anyhow!("no advisories found!"));
    }

    if output_mode == OutputMode::HumanReadable {
        status_ok!(
            "Loaded",
            "{} security advisories (from {})",
            advisories.len(),
            repo_path.display()
        );
    }

    let mut highest_id = Map::new();

    for advisory in advisories {
        let advisory_clone = advisory.clone();
        let metadata = advisory_clone.metadata;
        let id = metadata.id;
        let year = metadata.date.year();

        if let IdKind::RustSec = id.kind() {
            let id_num = id.numerical_part().unwrap();

            if let Some(&number) = highest_id.get(&year) {
                if number < id_num {
                    highest_id.insert(year, id_num);
                }
            } else {
                highest_id.insert(year, id_num);
            }
        }
    }

    let mut assignments = vec![];
    for collection in [Collection::Crates, Collection::Rust] {
        assign_ids_across_directory(
            collection,
            repo_path,
            &mut highest_id,
            output_mode,
            &mut assignments,
        )
        .with_context(|| {
            format!(
                "error assigning ids for {collection} in {}",
                repo_path.display()
            )
        })?;
    }

    if output_mode != OutputMode::GithubAction {
        return Ok(());
    }

    let mut title = format!("Assigned {}", assignments.join(", "));
    let mut dropped = 0;
    while title.len() > 255 {
        dropped += 1;
        let new = title.rsplit_once(", ").unwrap().0;
        title = format!("{new} and {dropped} more");
    }

    println!("{title}");
    Ok(())
}

///Assign ids to files with placeholder IDs within the directory defined by dir_path
fn assign_ids_across_directory(
    collection: Collection,
    repo_path: &Path,
    highest_ids: &mut Map<u32, u32>,
    output_mode: OutputMode,
    assignments: &mut Vec<String>,
) -> anyhow::Result<()> {
    let dir_path = repo_path.join(collection.to_string());
    let Ok(collection_entry) = fs::read_dir(dir_path) else {
        return Ok(());
    };

    for dir_entry in collection_entry {
        let unwrapped_dir_entry = dir_entry?;
        let dir_name = unwrapped_dir_entry
            .file_name()
            .into_string()
            .map_err(|os_str| anyhow!("couldn't parse directory name: {}", os_str.display()))?;

        let dir_path = unwrapped_dir_entry.path();
        for advisory_entry in fs::read_dir(dir_path.clone())? {
            let advisory_path = advisory_entry?.path();
            if !Advisory::is_draft(&advisory_path) {
                continue;
            }

            let advisory_data = fs::read_to_string(&advisory_path)
                .with_context(|| format!("couldn't open {}", advisory_path.display()))?;

            let advisory_parts = Parts::parse(&advisory_data)?;
            let advisory: Advisory =
                toml::from_str(advisory_parts.front_matter).with_context(|| {
                    format!(
                        "couldn't parse TOML front matter in {}",
                        advisory_path.display()
                    )
                })?;

            let year = advisory.metadata.date.year();
            let new_id = highest_ids.get(&year).copied().unwrap_or_default() + 1;
            let year_str = year.to_string();
            let string_id = format!("RUSTSEC-{year_str}-{new_id:04}");
            let mut writer =
                LineWriter::new(File::create(dir_path.join(format!("{string_id}.md")))?);

            let mut id_replaced = false;
            for line in BufReader::new(File::open(&advisory_path)?).lines() {
                let current_line = line?;
                if current_line.trim() == "id = \"RUSTSEC-0000-0000\"" {
                    writer.write_all(format!("id = \"{string_id}\"\n").as_ref())?;
                    id_replaced = true;
                } else {
                    let current_line_with_newline = format!("{current_line}\n");
                    writer.write_all(current_line_with_newline.as_ref())?;
                }
            }

            if !id_replaced {
                return Err(anyhow!(
                    "couldn't find placeholder ID in {}",
                    advisory_path.display()
                ));
            }

            highest_ids.insert(year, new_id);
            fs::remove_file(&advisory_path)?;
            if output_mode == OutputMode::HumanReadable {
                status_ok!("Assignment", "Assigned {} to {}", string_id, dir_name);
            } else {
                assignments.push(format!("{string_id} to {dir_name}"))
            }
        }
    }

    Ok(())
}
