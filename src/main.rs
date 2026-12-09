use eco_media_audit_registry::{AuditAction, AuditEvent, AuditRegistry};

fn main() {
    let mut registry = AuditRegistry::new();
    let event = AuditEvent {
        occurred_at: "2026-12-09T01:00:00Z".into(),
        actor: "release-bot".into(),
        action: AuditAction::Published,
        asset_id: "campaign-film-2026".into(),
        description: "Published approved master".into(),
    };
    match registry.append(event, b"sample master asset") {
        Ok(entry) => println!(
            "Recorded {:?} for {} with SHA-256 {}",
            entry.action, entry.asset_id, entry.content_sha256
        ),
        Err(error) => {
            eprintln!("audit append failed: {error:?}");
            std::process::exit(1);
        }
    }
}
