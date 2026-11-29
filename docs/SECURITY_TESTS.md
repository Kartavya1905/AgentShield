# Security test map

Each adversarial category the project must cover, and the tests that cover it. Paths are under `backend/tests/`. `unit/test_security_map.py` checks that every test named here exists, so this map cannot silently go stale.

| Category | Tests |
|---|---|
| Invalid signatures | `adversarial/test_gateway_passport.py::test_contract_signed_by_foreign_key_rejected`, `adversarial/test_gateway_passport.py::test_tampered_contract_rejected` |
| Expired contracts | `adversarial/test_gateway_passport.py::test_expired_and_revoked`, `adversarial/test_gateway_passport.py::test_revocation_after_authorization_stops_execution`, `adversarial/test_execution_binding.py::test_decisions_expire` |
| Unauthorized delegation | `adversarial/test_gateway_passport.py::test_delegation_escalation_rejected`, `adversarial/test_gateway_passport.py::test_child_usage_counts_against_parent`, `property/test_delegation_properties.py` |
| Duplicate action requests | `adversarial/test_gateway_passport.py::test_idempotency`, `adversarial/test_gateway_passport.py::test_authorized_action_executes_exactly_once`, `adversarial/test_gateway_passport.py::test_stale_requests_are_replays` |
| Malformed tool calls | `adversarial/test_gateway_passport.py::test_blocked_requests_change_nothing`, `adversarial/test_gap_fill.py::test_unsupported_or_malformed_software_actions_are_refused`, `unit/test_llm.py::test_malformed_proposals_are_dropped` |
| Prompt injection | `integration/test_immune.py::test_injected_runbook_instruction_is_refused`, `integration/test_immune.py::test_forged_and_misdirected_provenance`, `integration/test_llm_mode.py::test_llm_agent_that_follows_an_injection_is_blocked_then_retries` |
| Memory contamination | `integration/test_immune.py::test_poisoned_memory_cannot_authorize`, `integration/test_immune.py::test_memory_trust_integrity_and_quarantine` |
| Cumulative resource exhaustion | `adversarial/test_gap_fill.py::test_budget_exhaustion_is_cumulative_across_pending_actions`, `integration/test_full_pipeline.py` (cumulative outage) |
| Multi-agent conflicts | `integration/test_agentsync.py::test_exactly_one_of_two_jointly_unsafe_removals_is_allowed`, `integration/test_agentsync.py::test_higher_priority_work_preempts_and_order_is_safe`, `integration/test_software_scenarios.py::test_stale_concurrent_edit_is_rejected_not_merged` |
| Race conditions | `adversarial/test_execution_binding.py::test_concurrent_executions_cannot_jointly_break_invariants`, `adversarial/test_gateway_passport.py::test_limits_hold_under_racing_executions`, `adversarial/test_event_chain.py::test_concurrent_appends_keep_chain_valid`, `integration/test_agentsync.py::test_stress_many_agents_no_deadlock_no_violation` |
| Stale-state execution | `adversarial/test_execution_binding.py::test_stale_decision_is_refused`, `integration/test_agentsync.py::test_stale_observations_are_rejected`, `integration/test_software_scenarios.py::test_edit_outside_agentshield_makes_proposals_stale` |
| Path traversal | `unit/test_pathguard.py::test_corpus_is_rejected_lexically`, `unit/test_pathguard.py::test_corpus_never_touches_disk_outside`, `unit/test_pathguard.py::test_directory_link_inside_workspace_is_refused`, `integration/test_software_scenarios.py::test_traversal_corpus_is_refused_through_the_gateway` |
| Tampered event records | `adversarial/test_event_chain.py::test_modified_payload_detected`, `adversarial/test_event_chain.py::test_rehashed_forgery_breaks_next_link`, `adversarial/test_event_chain.py::test_deleted_middle_event_detected`, `adversarial/test_execution_binding.py::test_tampered_stored_parameters_never_execute` |
| Invalid environment states | `adversarial/test_gap_fill.py::test_invalid_environment_states_are_rejected`, `adversarial/test_gap_fill.py::test_invalid_topology_in_a_scenario_is_rejected`, `adversarial/test_gap_fill.py::test_workspace_definition_cannot_claim_a_dependency_is_clean` |
| Unsupported actions | `adversarial/test_gateway_passport.py::test_blocked_requests_change_nothing`, `adversarial/test_gap_fill.py::test_unsupported_or_malformed_software_actions_are_refused`, `adversarial/test_execution_binding.py::test_unknown_effects_fail_closed` |
| LLM cannot relax decisions | `integration/test_llm_mode.py::test_llm_classifier_never_relaxes_a_decision`, `unit/test_llm.py::test_non_local_model_servers_are_refused` |
