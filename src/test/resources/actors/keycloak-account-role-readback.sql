-- Supervisor-only diagnostic on a fresh disposable import, NOT a commissioning
-- or browser pass. Run with psql -X -A -t -q, supplying the already committed
-- owner_sub / owner_login as psql variables. One fixed boolean row; no user,
-- credential, token or role IDs are returned. No row / SQL error is inconclusive.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
WITH RECURSIVE
realm_row AS (SELECT id, default_role FROM realm WHERE name = 'p0v3'),
humans AS (SELECT u.id, u.username, u.enabled, u.email_verified, u.federation_link
           FROM user_entity u JOIN realm_row r ON r.id = u.realm_id WHERE u.service_account_client_link IS NULL),
owner_row AS (SELECT id FROM humans WHERE id = :'owner_sub' AND username = :'owner_login'
              AND enabled AND NOT email_verified AND federation_link IS NULL),
member_groups(id) AS (
    SELECT ug.group_id FROM user_group_membership ug JOIN owner_row o ON o.id = ug.user_id
    UNION SELECT g.parent_group FROM keycloak_group g JOIN member_groups m ON m.id = g.id
          JOIN realm_row r ON r.id = g.realm_id WHERE g.parent_group IS NOT NULL
),
assigned(id) AS (
    SELECT m.role_id FROM user_role_mapping m JOIN owner_row o ON o.id = m.user_id
    UNION SELECT m.role_id FROM group_role_mapping m JOIN member_groups g ON g.id = m.group_id
),
-- Keep the three starting points separate. Neither a default-role definition
-- nor a client's scope mapping assigns that permission to the imported user.
roots(kind, id) AS (
    SELECT 'owner', id FROM assigned UNION ALL SELECT 'default', default_role FROM realm_row
    UNION ALL SELECT 'scope', m.role_id FROM scope_mapping m JOIN client c ON c.id = m.client_id
        JOIN realm_row r ON r.id = c.realm_id WHERE c.client_id = 'account-console'
),
closure(kind, id) AS (
    SELECT kind, id FROM roots UNION SELECT c.kind, cr.child_role FROM composite_role cr
        JOIN closure c ON c.id = cr.composite
),
account_roles AS (
    SELECT k.id, k.name FROM keycloak_role k JOIN client a ON a.id = k.client
        JOIN realm_row r ON r.id = a.realm_id WHERE a.client_id = 'account'
),
resolved AS (SELECT c.kind, a.name FROM closure c JOIN account_roles a ON a.id = c.id)
SELECT EXISTS(SELECT FROM closure c JOIN realm_row r ON r.default_role = c.id WHERE kind = 'owner') AS holds_default,
       EXISTS(SELECT FROM resolved WHERE kind = 'default' AND name = 'view-profile') AS default_view,
       EXISTS(SELECT FROM resolved WHERE kind = 'default' AND name = 'manage-account') AS default_manage,
       EXISTS(SELECT FROM resolved WHERE kind = 'owner' AND name = 'view-profile') AS owner_view,
       EXISTS(SELECT FROM resolved WHERE kind = 'owner' AND name = 'manage-account') AS owner_manage,
       EXISTS(SELECT FROM resolved WHERE kind = 'scope' AND name = 'view-profile') AS console_scope_view,
       EXISTS(SELECT FROM resolved WHERE kind = 'scope' AND name = 'manage-account') AS console_scope_manage
WHERE (SELECT count(*) = 1 FROM humans) AND (SELECT count(*) = 1 FROM owner_row)
  AND (SELECT count(*) = 1 FROM realm_row WHERE default_role IS NOT NULL)
  AND (SELECT count(*) = 1 FROM client c JOIN realm_row r ON r.id = c.realm_id WHERE c.client_id = 'account-console')
  AND (SELECT count(*) = 2 FROM account_roles WHERE name IN ('view-profile', 'manage-account'));
ROLLBACK;
