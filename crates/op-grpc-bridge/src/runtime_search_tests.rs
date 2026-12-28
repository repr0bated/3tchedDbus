use super::*;

fn offer(source: SearchSource, fit: i64) -> Offer {
    Offer {
        source,
        fit,
        exact: false,
        asked: false,
    }
}

fn hit(source: SearchSource, place: &str, score: f32) -> SearchHit {
    SearchHit {
        source,
        place: place.into(),
        text: String::new(),
        score,
        links: vec![],
        evidence: None,
    }
}

#[test]
fn families_are_never_compared_by_score() {
    let code = vec![
        hit(SearchSource::Code, "c1", 0.2),
        hit(SearchSource::Code, "c2", 0.1),
    ];
    let compliance = vec![
        hit(SearchSource::Compliance, "p1", 0.9),
        hit(SearchSource::Compliance, "p2", 0.8),
        hit(SearchSource::Compliance, "p3", 0.7),
    ];
    let merged = merge(vec![code, vec![], compliance], 4);
    let places: Vec<_> = merged.iter().map(|hit| hit.place.as_str()).collect();
    assert_eq!(places, ["c1", "p1", "c2", "p2"]);
}

#[test]
fn a_question_that_names_something_finds_its_source() {
    let plugins = [
        "memory".to_owned(),
        "openflow".into(),
        "execution_delegation".into(),
    ];
    let names = |source, query| names_source(source, query, &plugins);
    assert!(names(SearchSource::Compliance, "what does AC-2 ask for?"));
    assert!(names(SearchSource::Compliance, "evidence for IA-5(1)"));
    assert!(!names(SearchSource::Compliance, "the UI-kit"));
    assert!(names(SearchSource::Code, "where is Runtime::call"));
    assert!(names(SearchSource::Code, "what is in runtime_step.rs?"));
    assert!(names(
        SearchSource::Plugins,
        "who may call execution_delegation"
    ));
    assert!(names(
        SearchSource::Plugins,
        "what does openflow.add_flow take"
    ));
    assert!(!names(SearchSource::Plugins, "is memory full"));
}

#[test]
fn step_may_only_name_sources_it_was_offered() {
    let call = |target| step::StepAction {
        kind: op_agents::agent::AgentActionKind::Call,
        target,
        ..step::StepAction::default()
    };
    let mut offers = [
        offer(SearchSource::Code, 1),
        offer(SearchSource::Knowledge, 1),
    ];
    assert_eq!(chosen(&[call(2), call(1)], &offers).unwrap(), [1, 0]);
    assert!(chosen(&[call(3)], &offers).is_err());
    assert!(chosen(&[call(0)], &offers).is_err());
    assert!(chosen(&[call(1), call(1)], &offers).is_err());
    offers[0].asked = true;
    assert!(chosen(&[call(1)], &offers).is_err());
}

#[test]
fn native_answers_keep_their_place() {
    let plugins = serde_json::json!({"results": [{"plugin_id": "oci", "score": 0.3, "text": "t"}]});
    let hits = native_hits(SearchSource::Plugins, &plugins).unwrap();
    assert_eq!(
        (hits[0].place.as_str(), hits[0].text.as_str()),
        ("oci", "t")
    );
    let memories = serde_json::json!({"results": [{"score": 0.3, "payload":
        {"entry_key": "k", "content": "said", "container_id": "ns"}}]});
    let hits = native_hits(SearchSource::Conversations, &memories).unwrap();
    assert_eq!(hits[0].text, "said");
    assert_eq!(hits[0].links[0].target, "ns");
    assert!(native_hits(SearchSource::Plugins, &serde_json::json!({})).is_err());
}

#[test]
fn fit_is_a_share_of_a_million() {
    assert_eq!(fit(&[1.0, 0.0], &[2.0, 0.0]), 1_000_000);
    assert_eq!(fit(&[1.0, 0.0], &[0.0, 1.0]), 0);
    assert_eq!(fit(&[1.0, 0.0], &[-1.0, 0.0]), 0);
    assert_eq!(fit(&[0.0, 0.0], &[1.0, 0.0]), 0);
}
