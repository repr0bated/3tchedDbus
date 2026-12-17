//! One installed package, with the exact ID returned by the guest. The
//! general plugin adapter opens the ambient bus and follows a well-known
//! name; this operation must stay on the original connection and owner.
use anyhow::{Context, Result, bail, ensure};
use futures::StreamExt;
use zbus::{Proxy, zvariant::OwnedObjectPath};

use super::Guest;

pub(super) const BUS_NAME: &str = "org.freedesktop.PackageKit";
const PACKAGE: &str = "chrome-remote-desktop";
// PackageKit pk-enum.h: PkFilterEnum and PkTransactionFlagEnum are bit
// positions, PkInfoEnum and PkExitEnum are scalar values.
const INSTALLED_FILTER: u64 = 1 << 2;
const SIMULATE: u64 = 1 << 2;
const INSTALLED: u32 = 1;
const REMOVING: u32 = 13;
const FINISHED: u32 = 18;
const STATUS_SETUP: u32 = 2;
const STATUS_REMOVE: u32 = 6;

#[derive(Clone, Copy)]
enum Action<'a> {
    Resolve,
    Simulate(&'a str),
    Remove(&'a str),
}

#[derive(Default)]
struct Evidence {
    selected: Option<String>,
    finished: bool,
}

impl Evidence {
    fn record(&mut self, action: Action<'_>, encoded: u32, id: &str) -> Result<()> {
        // Package and Packages encode update severity in the upper word.
        let info = encoded & 0xffff;
        ensure!(id.len() <= 4096 && !id.chars().any(|c| c.is_control() || c.is_whitespace()),
            "invalid package identifier");
        let mut fields = id.split(';');
        ensure!(fields.next() == Some(PACKAGE)
            && (0..3).all(|_| fields.next().is_some_and(|field| !field.is_empty()))
            && fields.next().is_none(), "unexpected package");
        match action {
            Action::Resolve => ensure!(info == INSTALLED, "not an installed package"),
            Action::Simulate(pin) => ensure!(id == pin && info == REMOVING && self.selected.is_none(),
                "unexpected simulated change"),
            Action::Remove(pin) => {
                // APT reports REMOVING at several milestones, then a
                // per-package FINISHED distinct from transaction Finished.
                ensure!(id == pin, "package selection changed");
                if info == FINISHED {
                    ensure!(self.selected.is_some(), "unmatched package completion");
                    self.finished = true;
                    return Ok(());
                }
                ensure!(info == REMOVING && !self.finished, "unexpected package action");
            }
        }
        if let Some(selected) = &self.selected {
            ensure!(selected == id, "ambiguous package transaction");
        } else {
            self.selected = Some(id.to_owned());
        }
        Ok(())
    }

    fn batch(&mut self, action: Action<'_>, items: &[(u32, &str, &str)]) -> Result<()> {
        ensure!((1..=256).contains(&items.len()), "invalid package batch");
        for &(encoded, id, _) in items {
            self.record(action, encoded, id)?;
        }
        Ok(())
    }

    fn progress(&self, action: Action<'_>, id: &str, status: u32, percent: u32) -> Result<()> {
        ensure!(matches!(action, Action::Remove(pin) if id == pin)
            && self.selected.as_deref() == Some(id) && !self.finished
            && matches!(status, STATUS_SETUP | STATUS_REMOVE) && percent <= 100,
            "unexpected package progress");
        Ok(())
    }

    fn finish(self, action: Action<'_>, exit: u32) -> Result<Option<String>> {
        ensure!(exit == 1, "package transaction unsuccessful");
        ensure!(!matches!(action, Action::Remove(_)) || self.finished,
            "missing per-package completion");
        ensure!(matches!(action, Action::Resolve) || self.selected.is_some(),
            "missing exact removal evidence");
        Ok(self.selected)
    }
}

async fn transaction(guest: &Guest, action: Action<'_>) -> Result<Option<String>> {
    guest.check().await?;
    let owner = guest.packages.as_str();
    let root = Proxy::new(&guest.bus, owner, "/org/freedesktop/PackageKit", BUS_NAME).await?;
    let path: OwnedObjectPath = root.call("CreateTransaction", &()).await?;
    let tx = Proxy::new(&guest.bus, owner, path.as_str(),
        "org.freedesktop.PackageKit.Transaction").await?;
    // Subscribe before submission. One ordered stream prevents Finished
    // overtaking an error, a collateral package or an unexpected action.
    let mut signals = tx.receive_all_signals().await?;
    match action {
        Action::Resolve => {
            tx.call::<_, _, ()>("Resolve", &(INSTALLED_FILTER, &[PACKAGE][..])).await?;
        }
        Action::Simulate(id) | Action::Remove(id) => {
            let flags = if matches!(action, Action::Simulate(_)) { SIMULATE } else { 0 };
            // No dependencies, no autoremove. Check the full scope again at
            // the last possible point, after the transaction was allocated.
            if flags == 0 {
                super::systemd::before_remove(guest).await?;
            }
            tx.call::<_, _, ()>("RemovePackages", &(flags, &[id][..], false, false)).await?;
        }
    }

    let mut rows = Evidence::default();
    for _ in 0..256 {
        let signal = signals.next().await.context("lost PackageKit transaction")?;
        let header = signal.header();
        let body = signal.body();
        match header.member().map(|member| member.as_str()) {
            Some("Package") => {
                let (info, id, _): (u32, &str, &str) = body.deserialize()?;
                rows.record(action, info, id)?;
            }
            Some("Packages") => {
                let batch: Vec<(u32, &str, &str)> = body.deserialize()?;
                rows.batch(action, &batch)?;
            }
            Some("Finished") => {
                let (exit, _): (u32, u32) = body.deserialize()?;
                return rows.finish(action, exit);
            }
            // No interactive requests, retries, or interpretation of an
            // ErrorCode (including package-not-found) as proof of absence.
            Some("ItemProgress") => {
                let (id, status, percent): (&str, u32, u32) = body.deserialize()?;
                rows.progress(action, id, status, percent)?;
            }
            _ => bail!("unexpected PackageKit transaction signal"),
        }
    }
    bail!("package transaction exceeded its signal bound")
}

pub(super) async fn preflight(guest: &Guest) -> Result<String> {
    let pin = transaction(guest, Action::Resolve).await?.context("package not installed")?;
    transaction(guest, Action::Simulate(&pin)).await?;
    Ok(pin)
}

pub(super) async fn remove(guest: &Guest, pin: &str) -> Result<()> {
    ensure!(transaction(guest, Action::Resolve).await?.as_deref() == Some(pin),
        "installed package changed");
    transaction(guest, Action::Simulate(pin)).await?;
    transaction(guest, Action::Remove(pin)).await?;
    ensure!(transaction(guest, Action::Resolve).await?.is_none(), "package is still installed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRD: &str = "chrome-remote-desktop;130.0;amd64;installed";

    #[test]
    fn installed_selection_rejects_multiple_architectures_and_noninstalled_results() {
        let mut rows = Evidence::default();
        rows.record(Action::Resolve, 1, CRD).unwrap();
        assert!(rows.record(Action::Resolve, 1, "chrome-remote-desktop;130.0;i386;installed").is_err());
        for (info, id) in [
            (2, CRD),
            (1, "google-chrome-stable;130;amd64;installed"),
            (1, "chrome-remote-desktop;;amd64;installed"),
            (1, "chrome-remote-desktop;130;amd64;installed;other"),
        ] {
            assert!(Evidence::default().record(Action::Resolve, info, id).is_err());
        }
        let oversized = format!("chrome-remote-desktop;{};amd64;installed", "1".repeat(4096));
        assert!(Evidence::default().record(Action::Resolve, 1, &oversized).is_err());
    }

    #[test]
    fn simulation_must_remove_the_exact_pin_and_nothing_else() {
        let sim = Action::Simulate(CRD);
        assert!(Evidence::default().finish(sim, 1).is_err());
        assert!(Evidence::default().record(sim, 18, CRD).is_err());
        assert!(Evidence::default().record(sim, 13, "chrome-remote-desktop;131;amd64;installed").is_err());
        assert!(Evidence::default().record(sim, 12, CRD).is_err());
        let mut rows = Evidence::default();
        rows.record(sim, 13, CRD).unwrap();
        assert!(rows.record(sim, 13, "xfce4;4.18;amd64;installed").is_err());
    }

    #[test]
    fn apt_progress_is_repeatable_only_for_the_exact_removal_pin() {
        let mut rows = Evidence::default();
        let remove = Action::Remove(CRD);
        for (status, percent) in [(6, 25), (2, 50), (6, 75)] {
            rows.record(remove, (8 << 16) | 13, CRD).unwrap();
            rows.progress(remove, CRD, status, percent).unwrap();
        }
        assert!(rows.progress(remove, "xfce4;4.18;amd64;installed", 6, 75).is_err());
        assert!(rows.progress(remove, CRD, 9, 75).is_err());
        assert!(rows.record(remove, (13 << 16) | 12, CRD).is_err());
        rows.record(remove, 18, CRD).unwrap();
        assert!(rows.record(remove, 13, CRD).is_err());
        assert_eq!(rows.finish(remove, 1).unwrap().as_deref(), Some(CRD));
    }

    #[test]
    fn aggregate_rows_cannot_hide_a_second_package_or_change_the_simulation() {
        let mut rows = Evidence::default();
        rows.batch(Action::Remove(CRD), &[(13, CRD, ""), (13, CRD, ""), (18, CRD, "")]).unwrap();
        assert_eq!(rows.finish(Action::Remove(CRD), 1).unwrap().as_deref(), Some(CRD));

        let mut rows = Evidence::default();
        assert!(rows.batch(Action::Simulate(CRD), &[
            (13, CRD, ""), (13, "xorg;1;amd64;installed", ""),
        ]).is_err());
        let mut rows = Evidence::default();
        rows.batch(Action::Resolve, &[(1, CRD, ""), (1, CRD, "")]).unwrap();
        assert_eq!(rows.finish(Action::Resolve, 1).unwrap().as_deref(), Some(CRD));
        assert!(Evidence::default().batch(Action::Remove(CRD), &[(13, CRD, ""); 257]).is_err());
    }

    #[test]
    fn failed_or_incomplete_transactions_never_prove_absence_or_removal() {
        assert!(Evidence::default().finish(Action::Resolve, 2).is_err());
        assert_eq!(Evidence::default().finish(Action::Resolve, 1).unwrap(), None);
        let remove = Action::Remove(CRD);
        let mut rows = Evidence::default();
        rows.record(remove, 13, CRD).unwrap();
        rows.record(remove, 18, CRD).unwrap();
        assert_eq!(rows.finish(remove, 1).unwrap().as_deref(), Some(CRD));
        assert!(Evidence::default().finish(remove, 1).is_err());
        let mut partial = Evidence::default();
        partial.record(remove, 13, CRD).unwrap();
        assert!(partial.finish(remove, 1).is_err());
    }
}
