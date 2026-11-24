
UPDATE service_connections AS c
SET scopes = '["*"]'::jsonb
FROM services AS s
WHERE s.id = c.service_id
  AND c.status = 'active'
  AND c.oauth_managed = false
  AND jsonb_typeof(c.scopes) = 'array'
  AND jsonb_array_length(c.scopes) = 0
  AND jsonb_typeof(s.scopes_available) = 'array'
  AND jsonb_array_length(s.scopes_available) = 0;
