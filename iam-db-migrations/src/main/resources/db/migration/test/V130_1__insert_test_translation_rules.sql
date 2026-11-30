-- MAP_VALUES
INSERT INTO translation_rule (
    issuer,
    resource_server_id,
    operation,
    rule_config,
    execution_order,
    created_at,
    updated_at
)
VALUES (
    'https://test-issuer.example.org',
    'protected-resource',
    'MAP_VALUES',
    '{
      "source": {
        "claim": "groups",
        "values": {
          "old-group": ["new-group"],
          "legacy-admin": ["admin", "super-admin"]
        }
      },
      "target": {
        "claim": "groups"
      }
    }',
    10,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
);

-- FILTER_VALUES
INSERT INTO translation_rule (
    issuer,
    resource_server_id,
    operation,
    rule_config,
    execution_order,
    created_at,
    updated_at
)
VALUES (
    'https://test-issuer.example.org',
    'protected-resource',
    'FILTER_VALUES',
    '{
      "source": {
        "claim": "roles",
        "values": ["user", "admin"]
      }
    }',
    20,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
);