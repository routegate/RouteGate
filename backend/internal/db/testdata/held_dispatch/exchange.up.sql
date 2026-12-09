-- Isolated #696 exchange fixture; NOT a production migration.
CREATE TABLE routegate_dispatch.removal_claims (
 operation_id uuid PRIMARY KEY REFERENCES routegate_dispatch.held_removals(operation_id),
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 delivery_expires_at timestamptz NOT NULL
);
CREATE TABLE routegate_dispatch.removal_results (
 operation_id uuid PRIMARY KEY REFERENCES routegate_dispatch.removal_claims(operation_id),
 evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence)='object'),
 received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE routegate_dispatch.removal_claims,routegate_dispatch.removal_results FROM PUBLIC;
CREATE TRIGGER rg177_claim_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
 ON routegate_dispatch.removal_claims FOR EACH STATEMENT
 EXECUTE FUNCTION routegate_dispatch.reject_receipt_mutation();
CREATE TRIGGER rg177_result_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
 ON routegate_dispatch.removal_results FOR EACH STATEMENT
 EXECUTE FUNCTION routegate_dispatch.reject_receipt_mutation();

-- Preserve the server-first locks without granting the caller UPDATE on
-- servers or agents. Recheck the bearer after waiting for the server lock.
CREATE FUNCTION routegate_dispatch.lock_exchange_agent(bearer_hash text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
 node uuid;
 agent_id uuid;
BEGIN
 SELECT a.server_id INTO node FROM public.agents a WHERE a.token_hash=bearer_hash;
 PERFORM s.id FROM public.servers s WHERE s.id=node FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT a.id INTO agent_id FROM public.agents a
 WHERE a.token_hash=bearer_hash AND a.server_id=node FOR UPDATE;
 RETURN agent_id;
END; $$;

-- Keep permission and session changes serialized with the delivery decision.
-- The caller checks the locked subject with the same predicate as issuance.
CREATE FUNCTION routegate_dispatch.lock_exchange_subject(actor_id uuid, session_id uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 LOCK TABLE public.user_roles,public.roles,public.role_permissions,public.permissions IN SHARE MODE;
 PERFORM u.id FROM public.users u JOIN public.auth_sessions s ON s.user_id=u.id
 WHERE u.id=actor_id AND s.id=session_id FOR SHARE OF u,s;
 RETURN FOUND;
END; $$;

REVOKE ALL ON FUNCTION routegate_dispatch.lock_exchange_agent(text),
 routegate_dispatch.lock_exchange_subject(uuid,uuid) FROM PUBLIC;
