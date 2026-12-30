use aisle_publish::compose::{ComposeFile, TriggerKind};

#[test]
fn repository_example_compose_parses_with_real_publish_parser() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let yaml = std::fs::read_to_string(manifest.join("../../examples/compose.yaml")).unwrap();
    let parsed = ComposeFile::parse(&yaml).expect("examples/compose.yaml must be valid for aisle-publish");
    let svc = parsed.services.get("sdk-app").expect("sdk-app service");
    assert_eq!(svc.x_aisle.scale.min_scale, 0);
    assert_eq!(svc.x_aisle.scale.max_scale, 3);
    assert!(svc.x_aisle.capabilities.db.contains(&"orders".to_string()));
    assert!(svc.x_aisle.capabilities.kv.contains(&"demo:*".to_string()));
    assert_eq!(svc.x_aisle.triggers.len(), 1);
    assert!(matches!(svc.x_aisle.triggers[0].kind, TriggerKind::PingSource { .. }));
}