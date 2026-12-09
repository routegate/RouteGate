GRANT USAGE ON SCHEMA public, routegate_dispatch TO {{role}};
GRANT EXECUTE ON FUNCTION routegate_dispatch.lock_exchange_agent(text),
 routegate_dispatch.lock_exchange_subject(uuid,uuid) TO {{role}};
GRANT SELECT (id, server_id, status, credential_generation, last_authenticated_heartbeat_generation,
 last_authenticated_heartbeat_at, capabilities) ON public.agents TO {{role}};
GRANT SELECT (id, vless_port, status, active_config_version_id) ON public.servers TO {{role}};
GRANT SELECT (id, state, vpn_account_id, server_id, agent_id, agent_credential_generation,
 baseline_version_id, candidate_hash, baseline_runtime_hash, candidate_runtime_hash,
 account_status, candidate_config) ON public.vpn_credential_revocations TO {{role}};
GRANT SELECT (operation_id, actor_user_id, actor_session_id, expires_at)
 ON public.vpn_credential_removal_dispatch_authorizations TO {{role}};
GRANT SELECT (id, server_id, status, vless_uuid) ON public.vpn_accounts TO {{role}};
GRANT SELECT (id, server_id, status, config_hash, rendered_config)
 ON public.config_versions TO {{role}};
GRANT SELECT (id, server_id, agent_id, config_version_id, status, action)
 ON public.config_apply_jobs TO {{role}};
GRANT SELECT (id, status, user_type) ON public.users TO {{role}};
GRANT SELECT (id, user_id, revoked_at, expires_at) ON public.auth_sessions TO {{role}};
GRANT SELECT (id, code) ON public.roles, public.permissions TO {{role}};
GRANT SELECT (user_id, role_id) ON public.user_roles TO {{role}};
GRANT SELECT (role_id, permission_id) ON public.role_permissions TO {{role}};
GRANT SELECT (operation_id, job_id, version_id) ON routegate_dispatch.held_removals TO {{role}};
GRANT SELECT (operation_id, claimed_at, delivery_expires_at), INSERT (operation_id, delivery_expires_at)
 ON routegate_dispatch.removal_claims TO {{role}};
GRANT SELECT (operation_id, evidence), INSERT (operation_id, evidence)
 ON routegate_dispatch.removal_results TO {{role}};
GRANT SELECT (attempt_id, operation_id, previous_attempt_id, expires_at, decision, signature)
 ON routegate_dispatch.removal_recovery_approvals TO {{role}};
GRANT SELECT (attempt_id, observation), INSERT (attempt_id, observation)
 ON routegate_dispatch.removal_recovery_observations TO {{role}};
GRANT SELECT (operation_id)
 ON routegate_dispatch.confirmed_removals TO {{role}};
