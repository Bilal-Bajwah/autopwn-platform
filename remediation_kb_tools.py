"""remediation_kb_tools.py - remediation guidance for findings produced by the extra scan tools
(Nuclei templates, Nmap NSE scripts, OS detection and the masscan sweep).

get_remediation() resolves 'NSE: vulners' to 'NSE' and 'Nuclei: <template name>' to 'Nuclei'
because it splits the finding type at the first colon.
"""
import sys


def _find_builder():
    for name in ("remediation_kb_ext", "remediation_kb"):
        fn = getattr(sys.modules.get(name), "_e", None)
        if callable(fn):
            return fn
    raise ImportError("remediation entry builder _e not found")


_e = _find_builder()

TOOL_ENTRIES = {
    "NSE": _e(
        "An Nmap NSE vulnerability script reported a weakness on an exposed service, or the "
        "detected service version matches known CVEs.",
        "Attackers can use the listed CVEs against the service; version-based matches can include "
        "false positives when the vendor back-ported fixes.",
        ["Read the CVE list and the script output in the finding detail.",
         "Confirm the installed package version and its changelog for back-ported fixes.",
         "Upgrade or patch the affected service, or disable it if it is not needed.",
         "Restrict access to the service port with a firewall rule."],
        {"shell": r'''apt list --installed 2>/dev/null | grep -i SERVICE_PACKAGE
sudo apt-get update && sudo apt-get install --only-upgrade SERVICE_PACKAGE
nmap -sV -Pn --script "vuln and safe" -p PORT TARGET'''},
        "Re-run the same NSE script; it must no longer report the issue.",
        "medium", "high", ["CWE-1395", "OWASP A03:2025 Software Supply Chain Failures"]),

    "Nuclei": _e(
        "A Nuclei template matched the target, which indicates a known CVE, misconfiguration or "
        "exposed resource.",
        "The matched weakness may allow information disclosure, unauthorized access or code execution "
        "depending on the template.",
        ["Open the finding: the parameter field holds the template id and the url shows the match.",
         "Apply the vendor fix or upgrade the affected component.",
         "Remove or protect the exposed resource and restrict it to trusted networks.",
         "Re-run the template to confirm the fix."],
        {"shell": r'''nuclei -u http://TARGET -id TEMPLATE_ID -duc'''},
        "Re-run the same template id; it must return no match.",
        "medium", "high", ["CWE-1395", "OWASP A02:2025 Security Misconfiguration"]),

    "OS Detection": _e(
        "The operating system and kernel family can be fingerprinted remotely.",
        "Attackers can choose exploits for the detected system; this is informational.",
        ["Keep the operating system and kernel fully patched.",
         "Limit exposed services so fewer fingerprinting probes get a response.",
         "Treat this finding as context for the other findings."],
        {"shell": r'''sudo apt-get update && sudo apt-get dist-upgrade'''},
        "Confirm the host runs a supported, fully patched operating system.",
        "low", "low", ["CWE-200"]),

    "Extra Open Ports": _e(
        "The full-port sweep found open TCP ports outside the Nmap top-ports list.",
        "Unlisted services are often forgotten, unpatched or unauthenticated.",
        ["Identify the service behind each listed port.",
         "Close ports that are not needed and stop the service.",
         "Allow only required ports in the firewall."],
        {"shell": r'''sudo ss -ltnp
sudo ufw default deny incoming
sudo ufw allow PORT/tcp'''},
        "Run the port sweep again; only intended ports may remain open.",
        "low", "medium", ["CWE-16", "OWASP A02:2025 Security Misconfiguration"]),
}
