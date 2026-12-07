#!/usr/bin/env bash
# Runs every AutoPwn regression suite, prints a one-line summary for each and shows failed checks.
cd "$(dirname "$0")" || exit 1
status=0
echo "== Route audit"
python3 audit_routes.py 2>/dev/null | grep "Every non-public route" || { echo "FAILED"; status=1; }
for suite in test_rbac test_rbac_phase2 test_rbac_hardening test_rbac_hardening2 test_rbac_hardening3 test_rbac_requests test_rbac_request_rules test_risk_scoring test_soc_engine test_soc_pipeline_hook test_soc_api test_soc_ui test_notifier test_soc_response test_soc_ui_response test_soc_scheduler test_forgot_reset test_log_mask test_soc_reports test_killswitch_ui test_two_factor test_two_factor_ui test_legacy_api_key test_setup test_api_docs test_risk_wording test_report_scope test_report_polish test_report_wording test_attack_path_wording test_attack_path_exposure test_cache_freshness test_access_control test_php_cve_fingerprint test_supply_chain test_exception_handling test_crypto_failures test_finding_maps test_injection_family test_auth_failures test_integrity_failures test_misconfig_gaps test_compliance_mapping test_mass_assignment_fp test_api_auth_gaps test_dns_supply_chain test_module8_final test_module8_extra test_ai_foundation test_ai_safety test_ai_triage test_ai_actions test_ai_api test_ai_ui test_ai_detail test_remediation_kb test_remediation_view test_report_remediation test_web_findings test_remediation_lookup test_remediation_dynamic test_redteam_foundation test_redteam_catalog test_redteam_plan test_redteam_tab test_report_charts test_report_integration test_report_consistency test_web_categories test_ssh_exec test_apache_range_fix test_owasp_labels test_nikto_cmd test_nmap_pn test_extra_scans test_tool_remediation test_scan_quality test_nmap_retry test_url_capture test_redteam_probers test_os_section test_web_risk test_web_risk_integration test_consolidated_report test_trend_web; do
  output=$(python3 "$suite.py" 2>&1)
  result=$(printf '%s\n' "$output" | grep "^RESULT")
  echo "== $suite: ${result:-NO RESULT (the suite crashed)}"
  case "$result" in
    *" 0 failed"*) ;;
    *)
      status=1
      printf '%s\n' "$output" | grep -E "FAIL|Traceback|Error" | head -15 | sed 's/^/     /'
      ;;
  esac
done
# Keep only the 5 newest live-database safety copies created by the RBAC suites.
ls -1t database/autopwn.db.bak-rbac-* 2>/dev/null | tail -n +6 | xargs -r rm -f
if [ "$status" -eq 0 ]; then echo "ALL SUITES PASSED"; else echo "SOME SUITES FAILED"; fi
exit $status
