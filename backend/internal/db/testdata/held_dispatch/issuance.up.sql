-- Isolated #695 issuance fixture against canonical schema 170.
-- NOT a production migration; enable only in disposable integration tests.
-- Only the isolated trusted database owner may consume signed decisions.
-- Ordinary Manager runtime provisioning never grants this schema.
CREATE SCHEMA routegate_dispatch;
REVOKE ALL ON SCHEMA routegate_dispatch FROM PUBLIC;

CREATE TABLE routegate_dispatch.held_removals (
 operation_id uuid PRIMARY KEY REFERENCES public.vpn_credential_removal_dispatch_stages(operation_id),
 server_id uuid NOT NULL REFERENCES public.servers(id),
 version_id uuid NOT NULL UNIQUE REFERENCES public.config_versions(id) DEFERRABLE INITIALLY DEFERRED,
 job_id uuid NOT NULL UNIQUE REFERENCES public.config_apply_jobs(id) DEFERRABLE INITIALLY DEFERRED,
 version_number integer NOT NULL CHECK (version_number > 0),
 signature_digest bytea NOT NULL CHECK (octet_length(signature_digest)=32),
 audience uuid NOT NULL,
 verifier_key bytea NOT NULL CHECK (octet_length(verifier_key)=32),
 traffic_verifier_key bytea NOT NULL CHECK (octet_length(traffic_verifier_key)=32 AND traffic_verifier_key<>verifier_key),
 writer_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
 writer_session name NOT NULL DEFAULT session_user,
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE routegate_dispatch.held_removals FROM PUBLIC;

CREATE FUNCTION routegate_dispatch.reject_receipt_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='held_revocation_receipt_retained';
END; $$;
CREATE TRIGGER rg176_receipt_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
 ON routegate_dispatch.held_removals FOR EACH STATEMENT
 EXECUTE FUNCTION routegate_dispatch.reject_receipt_mutation();

-- No credentials or authority are returned. The private receipt has to have
-- been written in this exact transaction by the protected coordinator.
CREATE FUNCTION public.routegate_matches_held_removal(kind text, node uuid, row_id uuid, row_data jsonb)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 SELECT EXISTS(
  SELECT 1 FROM routegate_dispatch.held_removals h
  JOIN public.vpn_credential_revocations r ON r.id=h.operation_id
  JOIN public.vpn_credential_removal_dispatch_stages s ON s.operation_id=h.operation_id
  JOIN public.vpn_credential_removal_dispatch_authorizations a ON a.operation_id=h.operation_id
  WHERE h.writer_session=session_user
    AND h.writer_xid=pg_current_xact_id_if_assigned()
    AND h.server_id=node AND r.server_id=node AND r.state='prepared'
    AND h.version_id=s.candidate_version_id AND h.job_id=s.apply_job_id
    AND a.expires_at>clock_timestamp()
    AND CASE kind
      WHEN 'version' THEN row_id=h.version_id AND row_data->'rendered_config'=r.candidate_config
        AND row_data @> jsonb_build_object(
        'version',h.version_number,'config_hash',r.candidate_hash,
        'status','held_for_revocation',
        'applied_at',NULL,'client_settings',NULL,'pinned',false)
      WHEN 'job' THEN row_id=h.job_id AND row_data @> jsonb_build_object(
        'config_version_id',h.version_id,'agent_id',s.agent_id,
        'status','held_for_revocation','action','apply',
        'started_at',NULL,'completed_at',NULL,'error_message',NULL)
        AND row_data->'request_payload'='{}'::jsonb
        AND row_data->'result_payload'='{}'::jsonb
      WHEN 'counter' THEN row_id=node AND row_data @> jsonb_build_object(
        'next_config_version',h.version_number+1)
      ELSE false
    END
 )
$$;

CREATE FUNCTION public.routegate_held_removal_job_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' AND NEW.status='held_for_revocation'
    AND public.routegate_matches_held_removal('job',NEW.server_id,NEW.id,to_jsonb(NEW)) THEN
  RETURN NEW;
 END IF;
 IF (TG_OP<>'INSERT' AND OLD.status='held_for_revocation')
    OR (TG_OP<>'DELETE' AND NEW.status='held_for_revocation') THEN
  RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='held_revocation_job_protected';
 END IF;
 IF TG_OP<>'INSERT' THEN PERFORM public.routegate_revocation_node_guard(OLD.server_id); END IF;
 IF TG_OP<>'DELETE' THEN PERFORM public.routegate_revocation_node_guard(NEW.server_id); END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER rg141_config_job ON public.config_apply_jobs;
CREATE TRIGGER rg141_config_job BEFORE INSERT OR UPDATE OR DELETE ON public.config_apply_jobs
 FOR EACH ROW EXECUTE FUNCTION public.routegate_held_removal_job_guard();

CREATE OR REPLACE FUNCTION public.routegate_revocation_version_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' AND NEW.status='held_for_revocation'
    AND public.routegate_matches_held_removal('version',NEW.server_id,NEW.id,to_jsonb(NEW)) THEN
  RETURN NEW;
 END IF;
 IF (TG_OP<>'INSERT' AND OLD.status='held_for_revocation')
    OR (TG_OP<>'DELETE' AND NEW.status='held_for_revocation') THEN
  RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='held_revocation_version_protected';
 END IF;
 IF TG_OP<>'INSERT' THEN
  IF EXISTS(SELECT 1 FROM vpn_credential_revocations WHERE baseline_version_id=OLD.id) THEN
   IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='revocation_proof_retained'; END IF;
   IF (to_jsonb(OLD)-ARRAY['pinned','status','applied_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['pinned','status','applied_at']) THEN RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='revocation_proof_retained'; END IF;
  END IF;
  PERFORM routegate_revocation_node_guard(OLD.server_id);
 END IF;
 IF TG_OP<>'DELETE' THEN PERFORM routegate_revocation_node_guard(NEW.server_id);RETURN NEW; END IF; RETURN OLD;
END; $$;

CREATE OR REPLACE FUNCTION public.routegate_revocation_server_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN PERFORM routegate_revocation_node_guard(OLD.id); RETURN OLD; END IF;
 IF NEW.next_config_version::bigint=OLD.next_config_version::bigint+1
    AND (to_jsonb(OLD)-'next_config_version')=(to_jsonb(NEW)-'next_config_version')
    AND public.routegate_matches_held_removal('counter',NEW.id,NEW.id,to_jsonb(NEW)) THEN
  RETURN NEW;
 END IF;
 IF (to_jsonb(OLD)-ARRAY['status','last_seen_at','updated_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['status','last_seen_at','updated_at']) THEN PERFORM routegate_revocation_node_guard(OLD.id); END IF;
 RETURN NEW;
END; $$;

-- Cancellation is a pre-dispatch operation. After issuance the reservation
-- is retained until a future scoped terminal transition can prove the outcome.
CREATE FUNCTION public.routegate_hold_dispatched_revocation() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF NEW.state IS DISTINCT FROM OLD.state
    AND EXISTS(SELECT 1 FROM routegate_dispatch.held_removals WHERE operation_id=OLD.id) THEN
  RAISE EXCEPTION USING ERRCODE='P0141',MESSAGE='held_revocation_requires_terminal_transition';
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION public.routegate_hold_dispatched_revocation() FROM PUBLIC;
CREATE TRIGGER rg176_retain_reservation BEFORE UPDATE OF state ON public.vpn_credential_revocations
 FOR EACH ROW EXECUTE FUNCTION public.routegate_hold_dispatched_revocation();

-- Acquire the same server row used by normal configuration writers. The
-- Coordinator can only acquire it for an existing revocation operation.
CREATE FUNCTION routegate_dispatch.lock_held_server(op uuid)
RETURNS TABLE (server_id uuid, next_version integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 SELECT s.id,s.next_config_version FROM public.servers s
 JOIN public.vpn_credential_revocations r ON r.server_id=s.id
 WHERE r.id=op FOR UPDATE OF s;
$$;

-- Called under the server lock. Recheck the bound preparation and Agent
-- while keeping direct UPDATE privileges out of the Coordinator login.
CREATE FUNCTION routegate_dispatch.lock_held_preparation(op uuid, node uuid, expected_agent uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 PERFORM r.id FROM public.vpn_credential_revocations r
 WHERE r.id=op AND r.server_id=node AND r.agent_id=expected_agent FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM a.id FROM public.agents a WHERE a.id=expected_agent AND a.server_id=node FOR UPDATE;
 RETURN FOUND;
END; $$;

-- Keep permission and session changes serialized with the delivery decision.
-- The caller checks the locked subject with the same predicate as issuance.
CREATE FUNCTION routegate_dispatch.lock_held_subject(actor_id uuid, session_id uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 LOCK TABLE public.user_roles,public.roles,public.role_permissions,public.permissions IN SHARE MODE;
 PERFORM u.id FROM public.users u JOIN public.auth_sessions s ON s.user_id=u.id
 WHERE u.id=actor_id AND s.id=session_id FOR SHARE OF u,s;
 RETURN FOUND;
END; $$;

REVOKE ALL ON FUNCTION routegate_dispatch.lock_held_server(uuid),
 routegate_dispatch.lock_held_preparation(uuid,uuid,uuid),
 routegate_dispatch.lock_held_subject(uuid,uuid) FROM PUBLIC;

-- Coordinator verifies the signed decision under the server lock before
-- invoking this writer with its dedicated trusted login.
CREATE FUNCTION routegate_dispatch.issue_held_removal(
    op uuid, node uuid, next_version integer, signed_digest bytea,
    candidate uuid, apply_job uuid, actor uuid, actor_session uuid,
    deployment uuid, signing_key bytea, traffic_key bytea
)
RETURNS TABLE(version_id uuid, job_id uuid, version_number integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    receipt routegate_dispatch.held_removals%ROWTYPE;
BEGIN
    INSERT INTO routegate_dispatch.held_removals
        (operation_id, server_id, version_id, job_id, version_number, signature_digest, audience, verifier_key, traffic_verifier_key)
    SELECT s.operation_id, node, s.candidate_version_id, s.apply_job_id,
           next_version, signed_digest, deployment, signing_key, traffic_key
    FROM public.vpn_credential_removal_dispatch_stages s
    JOIN public.vpn_credential_removal_dispatch_authorizations a USING (operation_id)
    WHERE s.operation_id = op AND s.candidate_version_id = candidate AND s.apply_job_id = apply_job
      AND s.actor_user_id = actor AND s.actor_session_id = actor_session
      AND a.expires_at > clock_timestamp()
    RETURNING * INTO STRICT receipt;

    INSERT INTO public.config_versions (id, server_id, version, config_hash, status, rendered_config)
    SELECT receipt.version_id, r.server_id, receipt.version_number, r.candidate_hash,
           'held_for_revocation', r.candidate_config
    FROM public.vpn_credential_revocations r WHERE r.id = op;

    INSERT INTO public.config_apply_jobs (id, server_id, agent_id, config_version_id, action, status)
    SELECT receipt.job_id, node, r.agent_id, receipt.version_id, 'apply', 'held_for_revocation'
    FROM public.vpn_credential_revocations r WHERE r.id = op;

    UPDATE public.servers SET next_config_version = next_config_version + 1
    WHERE id = node AND next_config_version = receipt.version_number;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'held removal version counter changed';
    END IF;
    RETURN QUERY SELECT receipt.version_id, receipt.job_id, receipt.version_number;
END;
$$;
REVOKE ALL ON FUNCTION routegate_dispatch.issue_held_removal(uuid,uuid,integer,bytea,uuid,uuid,uuid,uuid,uuid,bytea,bytea) FROM PUBLIC;
