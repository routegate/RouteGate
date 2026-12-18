GRANT USAGE ON SCHEMA public, routegate_dispatch TO {{role}};
GRANT EXECUTE ON FUNCTION routegate_dispatch.lock_held_server(uuid),
 routegate_dispatch.lock_held_preparation(uuid,uuid,uuid),
 routegate_dispatch.lock_held_subject(uuid,uuid),
 routegate_dispatch.lock_held_retirement(uuid),
 routegate_dispatch.issue_held_removal(uuid,uuid,integer,bytea,uuid,uuid,uuid,uuid,uuid,bytea,bytea),
 routegate_dispatch.confirm_held_removal(uuid,jsonb,bytea,bytea) TO {{role}};
GRANT SELECT (id, server_id, status, credential_generation, last_authenticated_heartbeat_generation,
 last_authenticated_heartbeat_at, capabilities, hostname, os, arch, agent_version) ON public.agents TO {{role}};
GRANT SELECT (id, active_config_version_id, name, deployment_role, hostname, public_ip, private_ip, location,
 provider, status, vless_port, vless_flow, vless_network, reality_private_key, reality_public_key,
 reality_short_id, reality_server_name, vpn_protocol, wireguard_port, wireguard_address, wireguard_dns,
 wireguard_private_key, wireguard_public_key, hysteria2_port, hysteria2_domain, hysteria2_acme_email,
 hysteria2_masquerade_url, shadowsocks_port, shadowsocks_method, shadowsocks_server_key,
 mtproto_port, mtproto_secret, mtproto_fronting_domain) ON public.servers TO {{role}};
GRANT SELECT (id, state, vpn_account_id, server_id, agent_id, agent_credential_generation,
 baseline_version_id, baseline_hash, candidate_hash, baseline_runtime_hash, candidate_runtime_hash,
 account_status, candidate_config) ON public.vpn_credential_revocations TO {{role}};
GRANT SELECT (operation_id, actor_user_id, actor_session_id, expires_at, issued_at, nonce,
 candidate_version_id, apply_job_id, agent_credential_generation, candidate_hash, candidate_runtime_hash)
 ON public.vpn_credential_removal_dispatch_authorizations TO {{role}};
GRANT SELECT (operation_id, candidate_version_id, apply_job_id, agent_credential_generation,
 baseline_version_id, candidate_hash, candidate_runtime_hash)
 ON public.vpn_credential_revocation_dispatch_bindings TO {{role}};
GRANT SELECT (id, server_id, status, vless_uuid, display_name, wireguard_public_key, wireguard_address,
 hysteria2_password, shadowsocks_user_key, created_at, config_updated_at) ON public.vpn_accounts TO {{role}};
GRANT SELECT (id, server_id, status, config_hash, rendered_config, version, created_at, applied_at, pinned)
 ON public.config_versions TO {{role}};
GRANT SELECT (id, server_id, agent_id, config_version_id, status, action) ON public.config_apply_jobs TO {{role}};
GRANT SELECT (id, status, user_type) ON public.users TO {{role}};
GRANT SELECT (id, user_id, revoked_at, expires_at) ON public.auth_sessions TO {{role}};
GRANT SELECT (id, code) ON public.roles, public.permissions TO {{role}};
GRANT SELECT (user_id, role_id) ON public.user_roles TO {{role}};
GRANT SELECT (role_id, permission_id) ON public.role_permissions TO {{role}};
GRANT SELECT (vpn_account_id, protocol, updated_at) ON public.vpn_client_profiles TO {{role}};
GRANT SELECT (vpn_account_id, protocol, desired_explicit, desired_enabled, updated_at) ON public.vpn_account_protocols TO {{role}};
GRANT SELECT (vpn_account_id, updated_at) ON public.vpn_account_routing_profiles TO {{role}};
GRANT SELECT (vpn_account_id, completed_at, target_server_id, source_server_id, state) ON public.vpn_account_transfers TO {{role}};
GRANT SELECT (vpn_account_id, enforcement_status) ON public.traffic_limits TO {{role}};
GRANT SELECT (id, name, description, is_default, created_at) ON public.routing_profiles TO {{role}};
GRANT SELECT (server_id, routing_profile_id) ON public.server_routing_profiles TO {{role}};
GRANT SELECT (id, name, priority, action, domains, domain_suffixes, domain_keywords, ip_cidrs, geo_sites, geo_ips,
 routing_profile_id, enabled, created_at) ON public.routing_profile_rules TO {{role}};
GRANT SELECT (operation_id, server_id, job_id, version_id, version_number, signature_digest, audience, verifier_key, traffic_verifier_key)
 ON routegate_dispatch.held_removals TO {{role}};
GRANT SELECT (operation_id, evidence, received_at) ON routegate_dispatch.removal_results TO {{role}};
GRANT SELECT (attempt_id, operation_id, previous_attempt_id, expires_at, decision, signature, created_at),
 INSERT (attempt_id, operation_id, previous_attempt_id, nonce, decision, signature, expires_at)
 ON routegate_dispatch.removal_recovery_approvals TO {{role}};
GRANT SELECT (operation_id, proof, verifier_key, signature, confirmed_at)
 ON routegate_dispatch.confirmed_removals TO {{role}};
