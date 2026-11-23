-- Incidents and alerts were all written with the placeholder tenant 'default'. Alerts carry their customer in raw_json;
-- give each alert that tenant, then give each incident the tenant of its first tenant-tagged alert. Rows whose alerts carry
-- no customer stay on 'default' (visible to operators only). Idempotent.
UPDATE alerts SET tenant_id = raw_json->>'customer_id'
 WHERE tenant_id = 'default' AND coalesce(raw_json->>'customer_id', '') <> '';

UPDATE incidents i SET tenant_id = a.tenant_id
  FROM (SELECT DISTINCT ON (incident_id) incident_id, tenant_id FROM alerts
         WHERE incident_id IS NOT NULL AND tenant_id <> 'default' ORDER BY incident_id, ts) a
 WHERE i.incident_id = a.incident_id AND i.tenant_id = 'default';
