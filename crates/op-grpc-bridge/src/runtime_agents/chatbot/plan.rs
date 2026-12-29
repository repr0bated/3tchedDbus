//! prepare(out 2048, facts 256, items 128 x 64). All fields little-endian
//! u32s. Version one copies the host's fixed choices, in offered order.
use super::Sample;
use crate::runtime_chat::recall::{HEADER, Item, Kind, MAX_BYTES};
use std::time::Duration;
use uuid::Uuid;

pub(super) const SOURCE: &str = include_str!("../../../../op-agents/steps/chatbot/source.hex");
pub(super) const DIGEST: &str = "0a1ae8faa392d8b09d2dd60e890eea16ece75601c576d75856e7332c4c917267";
pub(super) const CONTRACT: &str = include_str!("../../../../op-agents/steps/chatbot/contract.json");
const MAX_ROWS: usize = 128;
const FIXED: u32 = 1;
const NAMED: u32 = 2;
const DRAWING: u32 = 4;
const LIMIT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Move { Prepare, Repair, Restart, Stop }

pub(super) struct Choice {
    pub rows: Vec<[u32; 3]>,
    pub action: Move,
    pub search: bool,
    pub wait_ms: u32,
}

impl Sample {
    pub(super) fn offer(&mut self, items: &[Item], query: &str, advice_bytes: usize) {
        let mut available = [MAX_BYTES - HEADER.len(), 2400usize.saturating_sub(advice_bytes)];
        let mut remaining = [4, 2, 1, 1];
        self.offers.clear();
        for item in items.iter().take(MAX_ROWS) {
            let kind = item.kind as usize;
            let drawing = (Kind::Component as usize..=Kind::Subject as usize).contains(&kind);
            let size = item.text.len() + usize::from(!drawing);
            let budget = &mut available[usize::from(drawing)];
            let mut flags = if drawing { DRAWING } else { 0 };
            if item.named(query) { flags |= NAMED; }
            if size <= *budget && (!drawing || remaining[kind - 4] > 0) {
                flags |= FIXED;
                *budget -= size;
                if drawing { remaining[kind - 4] -= 1; }
            }
            // Random, nonzero and unique only for this turn. No selector,
            // memory key, text, identity or hash of them enters this form.
            let mut handle = Uuid::new_v4().as_u128() as u32;
            while handle == 0 || self.offers.iter().any(|row| row[1] == handle) {
                handle = handle.wrapping_add(1);
            }
            self.offers.push([kind as u32, handle, item.score, item.age_secs, size as u32,
                if drawing { 0 } else { 2000 }, item.past_use, flags]);
        }
        // Reserve explicitly named results before spending bytes on other
        // offers. If they cannot all fit, the routine cannot trim them.
        for drawing in [0, DRAWING] {
            let cap = self.capacity(drawing, advice_bytes);
            let mut total = 0;
            for row in self.offers.iter_mut().filter(|r| r[7] & DRAWING == drawing) {
                if row[7] & NAMED != 0 { row[7] |= FIXED; }
                if row[7] & FIXED != 0 { total += row[4]; }
            }
            for row in self.offers.iter_mut().rev().filter(|r| r[7] & (FIXED | NAMED | DRAWING) == (FIXED | drawing)) {
                if total <= cap { break; }
                row[7] &= !FIXED;
                total -= row[4];
            }
        }
    }

    fn capacity(&self, drawing: u32, advice_bytes: usize) -> u32 {
        if drawing == DRAWING { 2400u32.saturating_sub(advice_bytes as u32) }
        else { self.facts[3].min(MAX_BYTES as u32).saturating_sub(HEADER.len() as u32) }
    }

    pub(super) fn fixed(&self) -> Choice {
        Choice {
            rows: self.offers.iter().filter(|row| row[7] & FIXED != 0)
                .map(|r| [r[1], r[4], r[5]]).collect(),
            action: if self.facts[0] == 0 { Move::Prepare } else { Move::Repair },
            search: false, wait_ms: 2000,
        }
    }

    pub(super) fn buffers(&self, advice_bytes: usize, search_enabled: bool) -> ([u8; 256], [u8; 8192]) {
        fn write(out: &mut [u8], fields: &[u32]) {
            for (dst, field) in out.chunks_exact_mut(4).zip(fields) { dst.copy_from_slice(&field.to_le_bytes()); }
        }
        let mut facts = [0; 256];
        write(&mut facts, &self.facts);
        write(&mut facts[32..], &[1, self.offers.len() as u32, self.capacity(0, advice_bytes),
            self.capacity(DRAWING, advice_bytes), u32::from(search_enabled)]);
        let mut items = [0; 8192];
        for (dst, offer) in items.chunks_exact_mut(64).zip(&self.offers) { write(dst, offer); }
        (facts, items)
    }

    pub(super) fn decode(&self, output: &[u8], advice_bytes: usize, search_enabled: bool) -> Option<Choice> {
        if output.len() != 2048 { return None; }
        let word = |i: usize| u32::from_le_bytes(output[i..i+4].try_into().unwrap());
        let count = word(0) as usize;
        let action = match (self.facts[0], word(4)) {
            (0, 0) => Move::Prepare, (1, 1) => Move::Repair, (1, 2) => Move::Restart,
            (1, 3) => Move::Stop, _ => return None,
        };
        let search = word(8) == 1;
        let wait_ms = word(12);
        if count > self.offers.len() || count > MAX_ROWS || word(8) > 1 || wait_ms > 2000
            || (search && (!search_enabled || action != Move::Prepare || wait_ms == 0))
            || output[16 + count * 12..].iter().any(|b| *b != 0) { return None; }
        let mut seen = [false; MAX_ROWS];
        let mut available = [self.capacity(0, advice_bytes), self.capacity(DRAWING, advice_bytes)];
        let mut rows = Vec::with_capacity(count);
        for n in 0..count {
            let i = 16 + n * 12;
            let row = [word(i), word(i + 4), word(i + 8)];
            let index = self.offers.iter().position(|offer| offer[1] == row[0])?;
            let offer = self.offers[index];
            // Whole records only: an arbitrary truncation can turn JSON into
            // instructions or separate a claim from its source.
            if seen[index] || row[1] != offer[4] || row[2] > offer[5] { return None; }
            seen[index] = true;
            let left = &mut available[usize::from(offer[7] & DRAWING != 0)];
            *left = left.checked_sub(row[1])?;
            rows.push(row);
        }
        if self.offers.iter().zip(seen).any(|(r, chosen)| r[7] & NAMED != 0 && !chosen) { return None; }
        Some(Choice { rows, action, search, wait_ms })
    }

    pub(super) async fn run(
        &self, source: &str, digest: &str, advice_bytes: usize, search: bool,
    ) -> Option<Choice> {
        let (facts, items) = self.buffers(advice_bytes, search);
        let inputs: &[&[u8]] = &[&facts, &items];
        let (status, output) = tokio::time::timeout(LIMIT,
            crate::runtime_step::run_pinned_leaf(source, digest, 2048, inputs, 50)
        ).await.ok()?.ok()?;
        if status != 0 { return None; }
        self.decode(&output, advice_bytes, search)
    }

    pub(super) fn explore(&mut self, advice_bytes: usize) {
        if self.facts[1] == 0 || Uuid::new_v4().as_u128() % 20 != 0 { return; }
        let mut unused = self.offers.iter().filter(|row| row[7] & NAMED == 0
            && !self.chosen.iter().any(|r| r[0] == row[1]));
        let count = unused.clone().count();
        if count == 0 { return; }
        let Some(row) = unused.nth(Uuid::new_v4().as_u128() as usize % count) else { return };
        let group = row[7] & DRAWING;
        let mut free = self.capacity(group, advice_bytes);
        let mut replace = None;
        for (i, chosen) in self.chosen.iter().enumerate() {
            let Some(offer) = self.offers.iter().find(|r| r[1] == chosen[0]) else { return };
            if offer[7] & DRAWING != group { continue; }
            free = free.saturating_sub(chosen[1]);
            if offer[7] & NAMED == 0 && replace.is_none_or(|(_, size)| size < chosen[1]) {
                replace = Some((i, chosen[1]));
            }
        }
        let item = [row[1], row[4], row[5]];
        if free >= row[4] { self.chosen.push(item); }
        else if let Some((i, _)) = replace.filter(|(_, size)| free + *size >= row[4]) {
            self.chosen[i] = item;
        } else { return; }
        self.exploration = true;
    }
}
