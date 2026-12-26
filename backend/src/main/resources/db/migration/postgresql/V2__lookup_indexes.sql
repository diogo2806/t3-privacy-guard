-- Indexes for the lookups every screen and the retention purge make: actions and audit events of one incident, and
-- incidents by expiry. Additive only; the same indexes are declared on the JPA entities for H2 installations.

create index if not exists idx_action_incident on action_proposals (incident_id);
create index if not exists idx_audit_incident on audit_events (incident_id);
create index if not exists idx_incident_expires_at on incidents (expires_at);
