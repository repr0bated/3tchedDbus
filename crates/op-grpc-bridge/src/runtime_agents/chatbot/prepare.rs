use super::{Sample, TurnInput, TurnOutput, ChatMode, BackendContext, plan::{self, Move}};
use crate::chat_components::Search;
use crate::chat_stream::TurnGuard;
use crate::runtime_chat::recall::{self, Item, Kind};
use op_plugins::state_plugins::cognitive::{SearchOutput, SearchSource};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub(crate) struct Prepared {
    pub(crate) sample: Sample,
    items: Vec<Item>,
    pin: Option<super::gate::Pin>,
    advice_bytes: usize,
    search: Option<(String, Vec<(u8, usize)>)>,
    pub(crate) search_note: &'static str,
    deadline: Instant,
}

impl Prepared {
    pub(crate) async fn gather(
        ctx: &BackendContext<'_>, live: &TurnGuard, input: &TurnInput, references: Option<&Search>,
        mut agents: Vec<Item>, time_left: Duration,
    ) -> Self {
        let deadline = Instant::now() + time_left;
        let mut sample = Sample::for_turn(input);
        if input.mode != ChatMode::Personal && super::retained(input) { live.observe_handoffs(); }
        let pin = super::gate::active(ctx).ok().flatten();
        sample.version = pin.as_ref().map_or(1, |p| p.version);
        let mut items = Vec::new();
        let approved = input.search.as_ref().filter(|s| {
            input.mode != ChatMode::Personal && super::retained(input) && input.semantic_search
                && matches!(s.source, SearchSource::Knowledge | SearchSource::Code | SearchSource::Plugins)
                && !s.query.trim().is_empty() && s.query.len() <= 4000 && input.message.contains(&s.query)
        });
        let authorized = if let Some(s) = approved {
            ctx.runtime.authorize_nested(ctx.caller, "cognitive", "search").await.is_ok()
                && ctx.runtime.authorize_nested(ctx.caller, "cognitive", crate::runtime_search::authority(s.source)).await.is_ok()
        } else { false };
        let mut note = if input.search.is_some() { "No preliminary corpus search was completed. Do not claim search results." } else { "" };
        let mut search = None;
        let mut wait_ms = 2000;
        let mut remaining = Duration::from_millis(50);
        if let (Some(s), true, Some(pin)) = (approved, authorized, &pin) {
            let start = Instant::now();
            let choice = sample.run(&pin.source, &pin.digest, 0, true).await;
            remaining = remaining.saturating_sub(start.elapsed());
            if let Some(choice) = choice.filter(|choice| choice.search)
                && crate::chat_stream::turn_consent(ctx.operation_id) == Some(true)
            {
                wait_ms = choice.wait_ms;
                let wait = Duration::from_millis(wait_ms.into()).min(deadline.saturating_duration_since(Instant::now()));
                if !wait.is_zero() {
                    live.search_wait(Some(wait));
                    let result = ctx.canvas_call("cognitive", "search", json!({
                        "query": s.query, "source": s.source, "limit": 6,
                    })).await;
                    live.search_wait(None);
                    if let Ok(result) = result && result.receipt.success
                        && result.receipt.validate_attribution("cognitive", "search").is_ok()
                        && result.disclosure_caller.principal_id == ctx.caller.principal_id
                        && result.disclosure_caller.session_id == ctx.caller.session_id
                        && result.disclosure_caller.session_genesis == ctx.caller.session_genesis
                        && let Ok(found) = serde_json::from_value::<SearchOutput>(result.result)
                        && crate::chat_stream::turn_consent(ctx.operation_id) == Some(true)
                    {
                        if let Ok(Some(index)) = crate::runtime_cognitive::search_suggestion(ctx, &s.query, &found, s.source).await
                            && let Some(hit) = found.hits.get(usize::from(index))
                            && hit.source == s.source && !hit.place.is_empty() && hit.place.len() <= 256
                            && input.mode != ChatMode::Personal
                            && ctx.caller.authority.revalidate().await.is_ok()
                            && crate::chat_stream::turn_consent(ctx.operation_id) == Some(true)
                        {
                            live.push(json!({"type":"data-search-suggestion", "data":{
                                "search_id": found.search_id, "hit": index, "source": hit.source, "place": hit.place,
                            }}));
                        }
                        let mut indexes = Vec::new();
                        for (index, hit) in found.hits.into_iter().enumerate().take(6) {
                            if hit.source != s.source || !hit.score.is_finite() || hit.place.is_empty()
                                || hit.place.len() > 256 || hit.text.is_empty() { continue; }
                            let line = json!({"search_result": &hit.text[..hit.text.floor_char_boundary(800)], "source": hit.place}).to_string();
                            let mut item = Item::new(Kind::Hit, line, (hit.score * 1000.0) as u32);
                            item.name = Some(hit.place);
                            indexes.push((index as u8, items.len()));
                            items.push(item);
                        }
                        note = if indexes.is_empty() { "The requested search returned no usable hits." } else { "Cite used search hits with their exact source in brackets." };
                        search = Some((found.search_id, indexes));
                    }
                }
            }
        }
        if input.mode == ChatMode::ControlPlane && input.keep_memory {
            sample.repeated = ctx.runtime.chat().repeated_question(ctx, &input.chat_id, &input.message).await;
            let wait = Duration::from_millis(wait_ms.into()).min(deadline.saturating_duration_since(Instant::now()));
            if !wait.is_zero() && let Some(mut history) = recall::items(ctx, &input.message, input.semantic_search, wait).await {
                items.append(&mut history);
            }
        }
        items.append(&mut agents);
        let advice_bytes = references.map_or(0, |s| s.advice().len());
        if let Some(refs) = references {
            items.extend(refs.references().take(128usize.saturating_sub(items.len())));
        }
        sample.facts[2] = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
        sample.offer(&items, &input.message, advice_bytes);
        sample.advice_bytes = advice_bytes as u32;
        let choice = if let Some(pin) = &pin {
            tokio::time::timeout(remaining, sample.run(&pin.source, &pin.digest, advice_bytes, false)).await.ok().flatten()
        } else { None };
        let active = choice.is_some();
        sample.refused = pin.is_some() && !active;
        sample.chosen = choice.unwrap_or_else(|| sample.fixed()).rows;
        if active && super::retained(input) { sample.explore(advice_bytes); }
        if input.mode == ChatMode::ControlPlane && input.keep_memory {
            live.follow_memory(&ctx.caller.session_id, &items, &sample.offers, &sample.chosen);
        }
        Self { sample, items, pin, advice_bytes, search, search_note: note, deadline }
    }

    fn selected(&self, index: usize) -> bool {
        self.sample.chosen.iter().any(|r| r[0] == self.sample.offers[index][1])
    }

    pub(crate) fn context(&self, canvas: bool, advice: &str) -> String {
        let mut out = advice.to_owned();
        for choice in &self.sample.chosen {
            let Some(i) = self.sample.offers.iter().position(|row| row[1] == choice[0]) else { continue };
            if (self.sample.offers[i][7] & 4 != 0) != canvas { continue; }
            if !canvas {
                if out.is_empty() { out.push_str(recall::HEADER); }
                out.push('\n');
            }
            out.push_str(&self.items[i].text);
        }
        out
    }

    pub(crate) async fn repair(&mut self, failure: u32) -> Move {
        self.sample.repairs = self.sample.repairs.saturating_add(1);
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Move::Stop; }
        let Some(pin) = &self.pin else { return Move::Repair };
        let mut attempt = Sample { facts: self.sample.facts, offers: self.sample.offers.clone(), ..Sample::default() };
        attempt.facts[0] = 1;
        attempt.facts[2] = remaining.as_millis() as u32;
        attempt.facts[5] = self.sample.repairs;
        attempt.facts[6] = failure;
        let Some(choice) = attempt.run(&pin.source, &pin.digest, self.advice_bytes, false).await else {
            self.sample.refused = true;
            return Move::Repair;
        };
        if choice.action == Move::Restart { self.sample.chosen = choice.rows; }
        choice.action
    }

    pub(crate) fn observe(&mut self, output: &TurnOutput) -> Option<(String, u8)> {
        for (i, item) in self.items.iter().enumerate() {
            if self.selected(i) && matches!(item.kind, Kind::Memory | Kind::Chat | Kind::Tool)
                && item.name.as_deref().is_some_and(|name| output.text.contains(&format!("[{name}]")))
            { self.sample.cited += 1; }
        }
        let (search, hits) = self.search.take()?;
        for (index, i) in hits {
            if self.selected(i) && self.items[i].name.as_deref().is_some_and(|place| output.text.contains(&format!("[{place}]"))) {
                self.sample.search_used += 1;
                return Some((search, index));
            }
        }
        None
    }
}

pub(crate) fn handoff_evidence(value: &Value) -> i8 {
    if matches!(value["outcome"].as_str(), Some("refused" | "not_found" | "unavailable"))
        || matches!(value["lifecycle"].as_str(), Some("failed" | "interrupted" | "sent_back"))
        || value["result"]["state"] == "not_satisfied" { return -1; }
    let evidence = value["evidence"].as_array().is_some_and(|all| !all.is_empty() && all.iter().all(|e| e["satisfied"] == true));
    let grounded = value["result"]["state"] == "available" && value["reasoning_unverified"] == false
        && value["result"]["receipt_refs"].as_array().is_some_and(|refs| !refs.is_empty());
    if grounded || (value["lifecycle"] == "satisfied" && evidence) { 1 } else { 0 }
}
