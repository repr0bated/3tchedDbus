//! Compare admitted memory returns to the items offered on this control-plane
//! turn only. Keys never enter the numeric recording or the streamed parts.
use super::*;
use crate::runtime_chat::recall::{Item, Kind};
use op_plugins::state_plugins::project::{memory_namespace_for, ChatMode};

pub(super) struct Observation {
    namespace: String,
    offers: Vec<(String, bool)>,
    included: u32,
    omitted: u32,
}

impl TurnGuard {
    pub(crate) fn follow_memory(&self, session: &str, items: &[Item], offers: &[[u32; 8]], chosen: &[[u32; 3]]) {
        let offers: Vec<_> = items.iter().zip(offers).filter_map(|(item, offer)| {
            if !matches!(item.kind, Kind::Memory) { return None; }
            Some((item.name.clone()?, chosen.iter().any(|row| row[0] == offer[1])))
        }).collect();
        if offers.is_empty() { return; }
        let Ok(namespace) = memory_namespace_for(ChatMode::ControlPlane, session, None, None) else { return };
        if let Ok(mut turns) = TURNS.lock() && let Some(turn) = turns.get_mut(&self.operation)
            && !*turn.cancel.borrow() && turn.touched.elapsed() < turn.lifetime
        {
            turn.recall = Some(Observation { namespace, offers, included: 0, omitted: 0 });
        }
    }

    pub(crate) fn memory_use(&self) -> (u32, u32) {
        TURNS.lock().ok().and_then(|mut turns| turns.get_mut(&self.operation)?.recall.take())
            .map_or((0, 0), |r| (r.included, r.omitted))
    }
}

pub(crate) fn memory_result(operation: Uuid, method: &str, output: &Value) {
    let (Some(key), Some(namespace)) = (output["key"].as_str(), output["namespace"].as_str()) else { return };
    // Query listings contain keys, not values; only a successful exact fetch
    // is evidence that the model actually retrieved the missing memory.
    if method != "memory_retrieve" || output["found"] != true { return; }
    let Ok(mut turns) = TURNS.lock() else { return };
    let Some(turn) = turns.get_mut(&operation) else { return };
    if *turn.cancel.borrow() || turn.touched.elapsed() >= turn.lifetime { return; }
    let Some(recall) = turn.recall.as_mut().filter(|r| r.namespace == namespace) else { return };
    if let Some(i) = recall.offers.iter().position(|(name, _)| name == key) {
        if recall.offers.swap_remove(i).1 { recall.included += 1; } else { recall.omitted += 1; }
    }
}
