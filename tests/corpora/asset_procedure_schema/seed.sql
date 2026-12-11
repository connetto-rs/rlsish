INSERT INTO users (id, owned_namespace_id) VALUES
  ('10000000-0000-7000-8000-000000000001', '30000000-0000-7000-8000-000000000001'),
  ('10000000-0000-7000-8000-000000000002', '30000000-0000-7000-8000-000000000002');

WITH founded_organization AS (
INSERT INTO organizations (namespace_id, id, created_by_id)
  VALUES ('30000000-0000-7000-8000-000000000001', '20000000-0000-7000-8000-000000000001', '10000000-0000-7000-8000-000000000001')
RETURNING namespace_id, id
), organization_resource AS (
INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id)
SELECT namespace_id, id, 'organization', namespace_id, id FROM founded_organization
RETURNING namespace_id, id
)
INSERT INTO memberships (organization_namespace_id, organization_id, user_id, state)
SELECT namespace_id, id, '10000000-0000-7000-8000-000000000001', 'active' FROM organization_resource;

INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, parent_namespace_id, parent_id, parent_kind)
  VALUES ('30000000-0000-7000-8000-000000000001', '50000000-0000-7000-8000-000000000001', 'project',
    '30000000-0000-7000-8000-000000000001', '20000000-0000-7000-8000-000000000001',
    '30000000-0000-7000-8000-000000000001', '20000000-0000-7000-8000-000000000001', 'organization');
