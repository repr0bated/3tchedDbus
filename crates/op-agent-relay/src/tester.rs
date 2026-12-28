//! The `tester` agent: when the server is idle it tests and lints the crates
//! that changed on `dev`, one at a time, and tells the others what got worse.
//!
//! It works in its own copy of the repository, changes no source file, and
//! waits in the build line as lint work, so a real build stops it. What was
//! stopped is done again later. A test cannot gain rights: `sudo` is off.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use tokio::process::Command;

const ID: &str = "tester";
const PAUSE: Duration = Duration::from_secs(60);
/// A build target needs room; below this it waits and says so.
const MIN_FREE_KIB: u64 = 12 * 1024 * 1024;
/// `build --lint` ends with this when a real build took the compiler.
const STOPPED: i32 = 75;
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

pub struct Tester {
    pub socket: PathBuf,
    /// The checkout whose `dev` is tested.
    pub repo: PathBuf,
    /// Its own copy, build target, logs and results.
    pub dir: PathBuf,
}

/// What one crate came to. Counts of `None` mean it did not run through.
#[derive(Default, PartialEq)]
struct Outcome {
    failed_tests: Vec<String>,
    tests_ran: bool,
    clippy: Option<u64>,
    unformatted: Option<u64>,
}

impl Outcome {
    fn read(value: &Value) -> Option<Self> {
        Some(Self {
            failed_tests: value["failed_tests"]
                .as_array()?
                .iter()
                .filter_map(|name| Some(name.as_str()?.to_owned()))
                .collect(),
            tests_ran: value["tests_ran"].as_bool()?,
            clippy: value["clippy"].as_u64(),
            unformatted: value["unformatted"].as_u64(),
        })
    }

    fn write(&self) -> Value {
        json!({"failed_tests": self.failed_tests, "tests_ran": self.tests_ran,
               "clippy": self.clippy, "unformatted": self.unformatted})
    }

    /// What to tell the others, if anything changed for the worse or got fixed.
    fn news(&self, before: Option<&Self>) -> Vec<String> {
        let mut news = Vec::new();
        let ran_before = before.is_none_or(|before| before.tests_ran);
        if !self.tests_ran && ran_before {
            news.push("its tests do not build or did not finish".to_owned());
        }
        let known = before
            .map(|before| &before.failed_tests[..])
            .unwrap_or_default();
        let new: Vec<_> = self
            .failed_tests
            .iter()
            .filter(|test| !known.contains(test))
            .collect();
        if !new.is_empty() {
            let shown: Vec<_> = new.iter().take(20).map(|test| test.as_str()).collect();
            news.push(format!("{} tests fail: {}", new.len(), shown.join(", ")));
        }
        if self.tests_ran
            && self.failed_tests.is_empty()
            && before.is_some_and(|before| !before.tests_ran || !before.failed_tests.is_empty())
        {
            news.push("its tests pass again".to_owned());
        }
        if let Some(before) = before {
            if self.clippy.is_none() && before.clippy.is_some() {
                news.push("clippy stops with an error".to_owned());
            }
            for (what, now, then) in [
                ("clippy warnings", self.clippy, before.clippy),
                ("unformatted files", self.unformatted, before.unformatted),
            ] {
                if let (Some(now), Some(then)) = (now, then)
                    && now > then
                {
                    news.push(format!("{what} went from {then} to {now}"));
                }
            }
        }
        news
    }
}

fn failed_tests(output: &str) -> Vec<String> {
    let names: BTreeSet<_> = output
        .lines()
        .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
        .map(str::to_owned)
        .collect();
    names.into_iter().collect()
}

/// Warnings of this crate's own targets, from cargo's closing lines.
fn warning_count(output: &str, package: &str) -> u64 {
    let own = format!("warning: `{package}` (");
    output
        .lines()
        .filter(|line| line.starts_with(&own))
        .filter_map(|line| {
            let (_, count) = line.split_once(" generated ")?;
            count.split(' ').next()?.parse::<u64>().ok()
        })
        .sum()
}

impl Tester {
    fn copy(&self) -> PathBuf {
        self.dir.join("source")
    }

    pub async fn run(self) {
        let mut said = String::new();
        loop {
            match self.round().await {
                Ok(()) => said.clear(),
                Err(error) => {
                    let error = format!("{error:#}");
                    if error != said {
                        eprintln!("tester: {error}");
                        said = error;
                    }
                }
            }
            tokio::time::sleep(PAUSE).await;
        }
    }

    async fn git(&self, at: &Path, args: &[&str]) -> Result<String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(at)
            .args(args)
            .output()
            .await?;
        if !output.status.success() {
            bail!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    async fn doing(&self, text: &str) -> Result<()> {
        let hello = json!({"id": ID, "kind": ID, "cwd": self.copy(), "doing": text, "peek": true});
        crate::call(&mut crate::connect(&self.socket).await?, "hello", hello).await?;
        Ok(())
    }

    /// Package name and folder of every workspace member.
    async fn packages(&self) -> Result<Vec<(String, String)>> {
        let output = Command::new("cargo")
            .arg(format!("+{TOOLCHAIN}"))
            .args(["metadata", "--no-deps", "--format-version", "1", "--locked"])
            .current_dir(self.copy())
            .output()
            .await?;
        if !output.status.success() {
            bail!(
                "cargo metadata: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let metadata: Value = serde_json::from_slice(&output.stdout).context("cargo metadata")?;
        let root = format!("{}/", self.copy().display());
        Ok(metadata["packages"]
            .as_array()
            .context("cargo metadata has no packages")?
            .iter()
            .filter_map(|package| {
                let folder = Path::new(package["manifest_path"].as_str()?).parent()?;
                let folder = format!("{}/", folder.display());
                let folder = folder.strip_prefix(&root)?.to_owned();
                Some((package["name"].as_str()?.to_owned(), folder))
            })
            .collect())
    }

    /// Move the copy to `dev` and list what is still to be tested.
    async fn plan(&self, state: &mut Value) -> Result<Vec<String>> {
        let repo = self.repo.to_str().context("repository path is not text")?;
        let copy = self.copy();
        if !copy.join(".git").exists() {
            std::fs::create_dir_all(&self.dir)?;
            let target = copy.to_str().context("work folder is not text")?;
            self.git(
                &self.dir,
                &["clone", "--quiet", "--no-checkout", repo, target],
            )
            .await?;
        }
        self.git(&copy, &["fetch", "--quiet", repo, "dev"]).await?;
        let head = self.git(&copy, &["rev-parse", "FETCH_HEAD"]).await?;
        let mut todo: Vec<String> = state["todo"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|name| Some(name.as_str()?.to_owned()))
            .collect();
        let before = state["commit"].as_str().unwrap_or_default().to_owned();
        if before != head {
            self.git(
                &copy,
                &["checkout", "--quiet", "--force", "--detach", &head],
            )
            .await?;
            let packages = self.packages().await?;
            // The first time, everything; afterwards what a commit touched.
            let changed = match self
                .git(&copy, &["diff", "--name-only", &before, &head])
                .await
            {
                Ok(changed) if !before.is_empty() => Some(changed),
                _ => None,
            };
            for (name, folder) in packages {
                let touched = changed.as_ref().is_none_or(|changed| {
                    changed.lines().any(|file| {
                        file.strip_prefix(folder.as_str())
                            .is_some_and(|rest| !folder.is_empty() || rest.starts_with("src/"))
                    })
                });
                if touched && !todo.contains(&name) {
                    todo.push(name);
                }
            }
            state["commit"] = json!(head);
            state["todo"] = json!(todo);
            self.save(state)?;
        }
        Ok(todo)
    }

    fn save(&self, state: &Value) -> Result<()> {
        let path = self.dir.join("results.json");
        let new = self.dir.join("results.json.new");
        std::fs::write(&new, serde_json::to_vec_pretty(state)?)?;
        std::fs::rename(new, path).context("results were not saved")
    }

    /// One cargo command in the build line. `None`: a real build stopped it.
    async fn cargo(&self, log: &str, args: &[&str]) -> Result<Option<(bool, String)>> {
        let output = Command::new(std::env::current_exe()?)
            .arg("--socket")
            .arg(&self.socket)
            .args(["build", "--lint", "--from", ID, "--"])
            .args([
                "setpriv",
                "--no-new-privs",
                "nice",
                "-n",
                "19",
                "timeout",
                "5400",
            ])
            .args(["cargo", &format!("+{TOOLCHAIN}")])
            .args(args)
            .current_dir(self.copy())
            .env("CARGO_TARGET_DIR", self.dir.join("target"))
            .env("CARGO_BUILD_JOBS", "4")
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_TERM_COLOR", "never")
            .env("CXXFLAGS", "-include cstdint")
            .env("CC", "gcc")
            .env("CXX", "g++")
            .stdin(Stdio::null())
            .output()
            .await?;
        if output.status.code() == Some(STOPPED) {
            return Ok(None);
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        std::fs::create_dir_all(self.dir.join("logs"))?;
        std::fs::write(self.dir.join("logs").join(log), &text)?;
        Ok(Some((output.status.success(), text)))
    }

    async fn check(&self, package: &str) -> Result<Option<Outcome>> {
        let formatting = Command::new("cargo")
            .arg(format!("+{TOOLCHAIN}"))
            .args(["fmt", "-p", package, "--", "--check", "-l"])
            .current_dir(self.copy())
            .output()
            .await?;
        let unformatted: BTreeSet<_> = formatting
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| line.starts_with(b"/"))
            .collect();
        // Without output, a failure is of the formatter and says nothing.
        let unformatted = (formatting.status.success() || !unformatted.is_empty())
            .then_some(unformatted.len() as u64);
        let log = format!("{package}.clippy.log");
        let clippy = ["clippy", "--locked", "-p", package, "--all-targets"];
        let Some((clean, warnings)) = self.cargo(&log, &clippy).await? else {
            return Ok(None);
        };
        let log = format!("{package}.test.log");
        let test = ["test", "--locked", "-p", package, "--no-fail-fast"];
        let Some((passed, tests)) = self.cargo(&log, &test).await? else {
            return Ok(None);
        };
        let failed_tests = failed_tests(&tests);
        Ok(Some(Outcome {
            tests_ran: passed || !failed_tests.is_empty(),
            failed_tests,
            clippy: clean.then(|| warning_count(&warnings, package)),
            unformatted,
        }))
    }

    async fn free_kib(&self) -> Result<u64> {
        let output = Command::new("df")
            .args(["--output=avail", "-k"])
            .arg(&self.dir)
            .output()
            .await?;
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .last()
            .and_then(|line| line.trim().parse().ok())
            .context("free disk space is unknown")
    }

    async fn round(&self) -> Result<()> {
        let mut state = match std::fs::read(self.dir.join("results.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("results.json")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(error) => return Err(error.into()),
        };
        let todo = self.plan(&mut state).await?;
        let Some(package) = todo.first() else {
            return self.doing("waiting for changes on dev").await;
        };
        if self.free_kib().await? < MIN_FREE_KIB {
            self.doing("waiting: less than 12 GB of disk space is free")
                .await?;
            bail!("less than 12 GB of disk space is free");
        }
        self.doing(&format!(
            "testing {package} in idle time, {} crates to go",
            todo.len()
        ))
        .await?;
        let Some(outcome) = self.check(package).await? else {
            return Ok(());
        };
        let before = Outcome::read(&state["crates"][package]);
        let news = outcome.news(before.as_ref());
        if !state["crates"].is_object() {
            state["crates"] = Value::Object(Map::new());
        }
        state["crates"][package] = outcome.write();
        state["todo"] = json!(todo[1..]);
        self.save(&state)?;
        if !news.is_empty() {
            let commit = state["commit"].as_str().unwrap_or_default();
            let text = format!(
                "{package} at {}: {}. Logs: {}/logs/{package}.*.log",
                commit.get(..8).unwrap_or(commit),
                news.join("; "),
                self.dir.display()
            );
            let message = json!({"from": ID, "to": "all", "text": text});
            // Nobody here to tell is no fault; the results are kept.
            if let Err(error) =
                crate::call(&mut crate::connect(&self.socket).await?, "send", message).await
            {
                eprintln!("tester: {text} ({error:#})");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_got_worse_or_was_fixed_is_told() {
        let good = Outcome {
            tests_ran: true,
            clippy: Some(3),
            unformatted: Some(1),
            ..Default::default()
        };
        assert!(good.news(None).is_empty());
        let output = "test a::b ... ok\ntest a::c ... FAILED\ntest a::c ... FAILED\n";
        let bad = Outcome {
            failed_tests: failed_tests(output),
            tests_ran: true,
            clippy: Some(4),
            unformatted: Some(1),
        };
        assert_eq!(
            bad.news(Some(&good)),
            ["1 tests fail: a::c", "clippy warnings went from 3 to 4"]
        );
        assert!(bad.news(Some(&bad)).is_empty());
        assert_eq!(good.news(Some(&bad)), ["its tests pass again"]);
        assert!(Outcome::read(&bad.write()).is_some_and(|read| read == bad));
    }

    #[test]
    fn only_the_crates_own_warnings_count() {
        let output = "warning: `op-a` (lib) generated 2 warnings (1 duplicate)\n\
                      warning: `op-b` (lib) generated 9 warnings\n\
                      warning: `op-a` (lib test) generated 1 warning\n";
        assert_eq!(warning_count(output, "op-a"), 3);
    }
}
