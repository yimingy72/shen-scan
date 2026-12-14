-- Remove the obsolete serverless (cloud function) egress configuration.
-- Routing, deployment and auto-scaling code has been deleted; the remaining
-- single row only held an empty, disabled configuration without credentials.
DROP TABLE IF EXISTS serverless_proxy_settings;
