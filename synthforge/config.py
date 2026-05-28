"""
synthforge/config.py
Category definitions, generator dispatch table, UI themes, and preset management.
"""

import json
from pathlib import Path

from synthforge.generators import SynthForgeGenerators as G

# ─────────────────────────────────────────────────────────────────────────────
#  CATEGORY DEFINITIONS
#  Each tuple: (id, label, icon, [subcategories])
#  To add a new category, append here and add entries to DISPATCH below.
# ─────────────────────────────────────────────────────────────────────────────

CATEGORIES = [
    ("network", "Network Traffic", "📡", [
        "PCAP Records", "NetFlow v5/v9", "Snort/Suricata Alerts",
        "Firewall Logs – iptables", "Firewall Logs – Cisco ASA",
        "Firewall Logs – Palo Alto", "Firewall Logs – Fortinet",
        "Firewall Logs – pfSense", "Network Device Logs – Cisco IOS",
        "Network Device Logs – Juniper", "DNS Query Logs", "DHCP Logs",
        "Proxy Logs – Squid", "Proxy Logs – Bluecoat", "VPN Session Logs",
        "NetBIOS/LLMNR Logs", "BGP Route Updates",
    ]),
    ("windows", "Windows Artifacts", "🪟", [
        "Security Event Log (EVTX)", "System Event Log", "Application Event Log",
        "Sysmon Events", "PowerShell Script Logs", "Windows Defender Alerts",
        "Windows Firewall Logs", "Scheduled Tasks", "Registry Artifacts",
        "Prefetch Records", "MFT Records", "Browser History", "LSASS Memory Artifacts",
    ]),
    ("linux", "Linux Log Artifacts", "🐧", [
        "auth.log / secure", "syslog / messages", "kern.log",
        "Apache2 Access Log", "Nginx Access Log", "auditd Logs",
        "SSH Session Logs", "Cron Logs", "Bash History", "sudo Logs",
        "iptables Logs", "fail2ban Logs", "PAM Events",
    ]),
    ("macos", "macOS Log Artifacts", "🍎", [
        "Unified Logs (log show)", "system.log", "Security Framework Logs",
        "mDNSResponder Logs", "LaunchDaemon Events", "Spotlight Metadata",
        "FSEvents Records", "Safari History", "Terminal History",
    ]),
    ("cyber", "Cybersecurity / CMMC", "🔐", [
        "Vulnerability Findings (CVE)", "POAM Entries", "SSP Control Data",
        "CUI Asset Inventory", "Vendor Risk Profiles", "Incident Reports",
        "Penetration Test Findings", "SIEM Alerts", "Threat Hunting Records",
    ]),
    ("threatintel", "Threat Intelligence", "🕵️", [
        "IOC Feed (Hashes)", "IOC Feed (IPs/Domains)", "IOC Feed (URLs)",
        "Threat Actor Profiles", "OSINT Personas", "Malware Sample Records",
        "C2 Infrastructure", "Phishing Campaign Data", "Dark Web Mentions",
    ]),
    ("cloud", "Cloud / Infrastructure", "☁️", [
        "AWS CloudTrail Events", "AWS GuardDuty Findings", "Azure Activity Logs",
        "GCP Audit Logs", "Kubernetes Events", "Container Runtime Logs",
        "Exposed Secrets Records", "IAM Policy Records", "Terraform State Artifacts",
    ]),
    ("corporate", "Corporate / Identity", "🏢", [
        "Employee Directory", "Organization Records", "Federal Contracts",
        "Clearance Records", "Email Headers", "Active Directory Entries",
        "Help Desk Tickets", "Change Management Records", "Asset Inventory",
    ]),
]


# ─────────────────────────────────────────────────────────────────────────────
#  GENERATOR DISPATCH TABLE
#  Maps subcategory label -> generator function.
#  To add a new data type:
#    1. Add a static method to SynthForgeGenerators in generators.py
#    2. Add an entry here: "My New Type": G.my_new_generator,
# ─────────────────────────────────────────────────────────────────────────────

DISPATCH = {
    # NETWORK
    "PCAP Records":                     G.pcap_record,
    "NetFlow v5/v9":                    G.netflow_record,
    "Snort/Suricata Alerts":            G.snort_alert,
    "Firewall Logs – iptables":         G.fw_iptables,
    "Firewall Logs – Cisco ASA":        G.fw_cisco_asa,
    "Firewall Logs – Palo Alto":        G.fw_paloalto,
    "Firewall Logs – Fortinet":         G.fw_fortinet,
    "Firewall Logs – pfSense":          G.fw_pfsense,
    "Network Device Logs – Cisco IOS":  G.net_device_cisco,
    "Network Device Logs – Juniper":    G.net_device_cisco,
    "DNS Query Logs":                   G.dns_log,
    "DHCP Logs":                        G.dhcp_log,
    "Proxy Logs – Squid":               G.proxy_squid,
    "Proxy Logs – Bluecoat":            G.proxy_squid,
    "VPN Session Logs":                 G.vpn_log,
    "NetBIOS/LLMNR Logs":               G.dns_log,
    "BGP Route Updates":                G.bgp_update,
    # WINDOWS
    "Security Event Log (EVTX)":        G.win_security_event,
    "System Event Log":                 G.win_security_event,
    "Application Event Log":            G.win_security_event,
    "Sysmon Events":                    G.sysmon_event,
    "PowerShell Script Logs":           G.powershell_log,
    "Windows Defender Alerts":          G.win_defender_alert,
    "Windows Firewall Logs":            G.fw_iptables,
    "Scheduled Tasks":                  G.win_security_event,
    "Registry Artifacts":               G.registry_artifact,
    "Prefetch Records":                 G.win_prefetch,
    "MFT Records":                      G.win_prefetch,
    "Browser History":                  G.proxy_squid,
    "LSASS Memory Artifacts":           G.sysmon_event,
    # LINUX
    "auth.log / secure":                G.linux_auth,
    "syslog / messages":                G.linux_syslog,
    "kern.log":                         G.linux_syslog,
    "Apache2 Access Log":               G.apache_log,
    "Nginx Access Log":                 G.apache_log,
    "auditd Logs":                      G.linux_auditd,
    "SSH Session Logs":                 G.linux_auth,
    "Cron Logs":                        G.linux_syslog,
    "Bash History":                     G.bash_history,
    "sudo Logs":                        G.linux_auth,
    "iptables Logs":                    G.fw_iptables,
    "fail2ban Logs":                    G.linux_auth,
    "PAM Events":                       G.linux_auth,
    # MACOS
    "Unified Logs (log show)":          G.macos_unified_log,
    "system.log":                       G.macos_unified_log,
    "Security Framework Logs":          G.macos_unified_log,
    "mDNSResponder Logs":               G.macos_unified_log,
    "LaunchDaemon Events":              G.macos_unified_log,
    "Spotlight Metadata":               G.macos_fsevents,
    "FSEvents Records":                 G.macos_fsevents,
    "Safari History":                   G.proxy_squid,
    "Terminal History":                 G.bash_history,
    # CYBER / CMMC
    "Vulnerability Findings (CVE)":     G.vulnerability_finding,
    "POAM Entries":                     G.poam_entry,
    "SSP Control Data":                 G.ssp_control,
    "CUI Asset Inventory":              G.cui_asset,
    "Vendor Risk Profiles":             G.vendor_risk,
    "Incident Reports":                 G.vulnerability_finding,
    "Penetration Test Findings":        G.vulnerability_finding,
    "SIEM Alerts":                      G.snort_alert,
    "Threat Hunting Records":           G.snort_alert,
    # THREAT INTEL
    "IOC Feed (Hashes)":                G.ioc_hash,
    "IOC Feed (IPs/Domains)":           G.ioc_network,
    "IOC Feed (URLs)":                  G.ioc_network,
    "Threat Actor Profiles":            G.threat_actor,
    "OSINT Personas":                   G.osint_persona,
    "Malware Sample Records":           G.ioc_hash,
    "C2 Infrastructure":                G.c2_infrastructure,
    "Phishing Campaign Data":           G.ioc_network,
    "Dark Web Mentions":                G.osint_persona,
    # CLOUD
    "AWS CloudTrail Events":            G.aws_cloudtrail,
    "AWS GuardDuty Findings":           G.aws_cloudtrail,
    "Azure Activity Logs":              G.aws_cloudtrail,
    "GCP Audit Logs":                   G.aws_cloudtrail,
    "Kubernetes Events":                G.kubernetes_event,
    "Container Runtime Logs":           G.kubernetes_event,
    "Exposed Secrets Records":          G.exposed_secret,
    "IAM Policy Records":               G.aws_cloudtrail,
    "Terraform State Artifacts":        G.aws_cloudtrail,
    # CORPORATE
    "Employee Directory":               G.employee_record,
    "Organization Records":             G.vendor_risk,
    "Federal Contracts":                G.federal_contract,
    "Clearance Records":                G.employee_record,
    "Email Headers":                    G.employee_record,
    "Active Directory Entries":         G.ad_entry,
    "Help Desk Tickets":                G.poam_entry,
    "Change Management Records":        G.poam_entry,
    "Asset Inventory":                  G.cui_asset,
}


def generate_records(subcat: str, count: int) -> list:
    """Generate `count` records for the given subcategory label."""
    fn = DISPATCH.get(subcat)
    if not fn:
        return [{"error": f"No generator registered for '{subcat}'"}]
    records = []
    for _ in range(count):
        try:
            records.append(fn())
        except Exception as exc:
            records.append({"error": str(exc)})
    return records


# ─────────────────────────────────────────────────────────────────────────────
#  THEMES
# ─────────────────────────────────────────────────────────────────────────────

THEMES = {
    "dark": {
        "BG":        "#08090d",
        "BG2":       "#0e1017",
        "PANEL":     "#111420",
        "PANEL2":    "#161b2e",
        "BORDER":    "#1e2540",
        "ACCENT":    "#00c8ff",
        "ACCENT2":   "#ff5f1f",
        "GREEN":     "#00e87a",
        "YELLOW":    "#ffd700",
        "RED":       "#ff3355",
        "MUTED":     "#5a659a",
        "TEXT":      "#d4daf0",
        "TEXT2":     "#8a95b8",
        "TITLEBAR":  "#070810",
        "STATUSBAR": "#070810",
        "TREE_SEL":  "#1a2040",
        "MONO_FG":   "#00e87a",
    },
    "light": {
        "BG":        "#f0f2f8",
        "BG2":       "#ffffff",
        "PANEL":     "#e4e8f4",
        "PANEL2":    "#d8dded",
        "BORDER":    "#b8c0d8",
        "ACCENT":    "#0060c8",
        "ACCENT2":   "#e04800",
        "GREEN":     "#007a40",
        "YELLOW":    "#b88000",
        "RED":       "#cc0030",
        "MUTED":     "#6070a0",
        "TEXT":      "#18202e",
        "TEXT2":     "#3a4868",
        "TITLEBAR":  "#1a2048",
        "STATUSBAR": "#1a2048",
        "TREE_SEL":  "#ccd4ec",
        "MONO_FG":   "#005030",
    },
}

# Active theme globals — mutated by _apply_theme()
ACTIVE_THEME = "dark"
BG = PANEL = PANEL2 = BG2 = BORDER = ACCENT = ACCENT2 = ""
GREEN = YELLOW = RED = MUTED = TEXT = TEXT2 = ""
TITLEBAR = STATUSBAR = TREE_SEL = MONO_FG = ""


def apply_theme(name: str) -> None:
    """Apply a named theme, updating all module-level color globals."""
    global ACTIVE_THEME, BG, BG2, PANEL, PANEL2, BORDER, ACCENT, ACCENT2
    global GREEN, YELLOW, RED, MUTED, TEXT, TEXT2
    global TITLEBAR, STATUSBAR, TREE_SEL, MONO_FG
    ACTIVE_THEME = name
    t = THEMES[name]
    BG = t["BG"]; BG2 = t["BG2"]; PANEL = t["PANEL"]; PANEL2 = t["PANEL2"]
    BORDER = t["BORDER"]; ACCENT = t["ACCENT"]; ACCENT2 = t["ACCENT2"]
    GREEN = t["GREEN"]; YELLOW = t["YELLOW"]; RED = t["RED"]
    MUTED = t["MUTED"]; TEXT = t["TEXT"]; TEXT2 = t["TEXT2"]
    TITLEBAR = t["TITLEBAR"]; STATUSBAR = t["STATUSBAR"]
    TREE_SEL = t["TREE_SEL"]; MONO_FG = t["MONO_FG"]


apply_theme("light")  # default — light mode on startup


# ─────────────────────────────────────────────────────────────────────────────
#  PRESETS  (~/.synthforge_presets.json)
# ─────────────────────────────────────────────────────────────────────────────

PRESET_FILE = Path.home() / ".synthforge_presets.json"


def load_presets() -> dict:
    if PRESET_FILE.exists():
        try:
            return json.loads(PRESET_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def save_presets(presets: dict) -> None:
    try:
        PRESET_FILE.write_text(json.dumps(presets, indent=2), encoding="utf-8")
    except OSError:
        pass  # non-fatal — presets are a convenience feature
