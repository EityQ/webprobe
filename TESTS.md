# Tests — webprobe

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests
```

**74 tests total.**

## test_cli.TestAgainstFixture

- `test_bad_crawl_bounds_are_usage_errors`
- `test_cookies_json`
- `test_crawl_text`
- `test_exposure_text_and_json_never_prints_body`
- `test_headers_text_and_json`
- `test_invalid_url_is_usage_error`
- `test_missing_parameter_is_usage_error`
- `test_params_text_and_json`
- `test_scan_aggregates_and_skips_tls_on_http`
- `test_sqli_blind_flag`
- `test_sqli_json`
- `test_unreachable_target_is_friendly_runtime_error`
- `test_xss_defaults_to_only_parameter`
- `test_xss_headers_flag`

## test_cli.TestAuthorizationGate

- `test_every_command_refuses_without_authorized`
- `test_gate_runs_before_url_validation`

## test_cli.TestHelpAndVersion

- `test_no_args_prints_help_and_exits_zero`
- `test_subcommand_help_has_examples_and_warning`
- `test_unknown_command_is_usage_error`
- `test_version`

## test_crawl_tls.TestCrawl

- `test_depth_and_page_caps`
- `test_inventory_of_forms_and_parameters`
- `test_never_leaves_the_origin`

## test_crawl_tls.TestTlsLogic

- `test_expiry_math`
- `test_hostname_matching_and_wildcards`
- `test_parse_target`
- `test_summarize_expired_mismatched_weak_cert`
- `test_summarize_expiring_soon_and_self_signed`
- `test_summarize_healthy_cert`

## test_headers_cookies.TestCookies

- `test_cookie_variants_audited`
- `test_no_cookies_is_info`
- `test_parse_set_cookie`
- `test_session_cookie_without_httponly_is_medium`

## test_headers_cookies.TestHeaders

- `test_frame_ancestors_satisfies_clickjacking`
- `test_grade_scale`
- `test_hsts_checked_only_over_https`
- `test_insecure_page_flags_missing_headers`
- `test_secure_page_grades_well`
- `test_weak_csp_and_short_hsts_flagged`

## test_params_exposure.TestExposure

- `test_body_content_never_in_result`
- `test_classify_units`
- `test_curated_list_shape`
- `test_exposed_paths_classified`
- `test_public_files_are_not_exposures`

## test_params_exposure.TestParams

- `test_form_and_script_sources`
- `test_json_keys_recursive`
- `test_json_keys_units`
- `test_script_heuristics_units`

## test_report.TestReport

- `test_build_report_aggregates_sections`
- `test_counts_and_highest`
- `test_render_findings`
- `test_sort_worst_first`
- `test_summary_line`

## test_xss_sqli.TestSqli

- `test_blind_differential_confirmed`
- `test_blind_safe_endpoint`
- `test_blind_string_parameter`
- `test_boolean_pair_shapes`
- `test_boolean_pairs_shapes`
- `test_error_and_differential_detected`
- `test_error_signatures_per_dbms`
- `test_normalize_body_strips_volatile`
- `test_safe_endpoint_has_no_indicators`
- `test_similarity`

## test_xss_sqli.TestXss

- `test_analyze_json_units`
- `test_analyze_reflection_units`
- `test_attribute_context`
- `test_escaped_reflection_is_info`
- `test_header_reflection`
- `test_headers_not_reflected_by_default`
- `test_json_string_escaped`
- `test_json_string_unescaped`
- `test_not_reflected`
- `test_script_context`
- `test_unescaped_reflection_in_body`
