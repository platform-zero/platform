-- Supervisor-only native readback, after identity-db-finalize and before first login.
-- Run with psql -X against the fresh keycloak DB over verified TLS, using a protected
-- DB-read identity and psql variables owner_sub, owner_login, owner_email. No password input.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
WITH owner AS (
    SELECT u.id
    FROM user_entity u JOIN realm r ON r.id = u.realm_id
    WHERE r.name = 'p0v3' AND u.id = :'owner_sub' AND u.username = :'owner_login'
      AND u.email = :'owner_email' AND u.enabled AND NOT u.email_verified
      AND u.service_account_client_link IS NULL AND u.federation_link IS NULL
)
SELECT (SELECT count(*) FROM owner) = 1
  AND (SELECT count(*) FROM user_entity u JOIN realm r ON r.id = u.realm_id
       WHERE r.name = 'p0v3' AND u.service_account_client_link IS NULL) = 1
  AND NOT EXISTS (SELECT 1 FROM user_entity u JOIN realm r ON r.id = u.realm_id
                  WHERE r.name = 'master')
  AND (SELECT array_agg(g.name::text ORDER BY g.name) FROM owner o
       JOIN user_group_membership m ON m.user_id = o.id
       JOIN keycloak_group g ON g.id = m.group_id) IS NOT DISTINCT FROM ARRAY['operators', 'users']
  AND (SELECT array_agg(a.required_action::text ORDER BY a.required_action) FROM owner o
       JOIN user_required_action a ON a.user_id = o.id) IS NOT DISTINCT FROM ARRAY['CONFIGURE_TOTP', 'UPDATE_PASSWORD']
  AND (SELECT count(*) FROM owner o JOIN credential c ON c.user_id = o.id
       WHERE c.type = 'password' AND length(c.secret_data) > 0) = 1
  AND NOT EXISTS (SELECT 1 FROM owner o JOIN user_role_mapping m ON m.user_id = o.id
                  JOIN keycloak_role kr ON kr.id = m.role_id JOIN client c ON c.id = kr.client
                  WHERE c.client_id = 'realm-management') AS owner_readback
\gset
\if :owner_readback
  \echo 'Keycloak commissioning readback passed (MFA enrollment not yet verified)'
\else
  -- Do not echo rows, credentials, or actor details on failure.
  DO $$ BEGIN RAISE EXCEPTION 'Keycloak commissioning readback failed'; END $$;
\endif
ROLLBACK;
