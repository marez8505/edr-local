"""
EDR Local - Threat Detector
Rule-based threat detection engine that analyzes processes, network connections,
and file system events against known-bad patterns and custom IOCs.
"""

import re
import logging

logger = logging.getLogger(__name__)


class ThreatDetector:
    """
    Stateless rule-based threat analyzer.
    Checks process, network, and file data against:
    - Hard-coded heuristic rules
    - Custom IOCs loaded from the database
    """

    # -------------------------------------------------------------------
    # Hard-coded heuristic rules
    # -------------------------------------------------------------------

    # Suspicious process name fragments (lowercase match)
    SUSPICIOUS_PROCESS_NAMES = {
        'mimikatz', 'meterpreter', 'cobalt', 'empire', 'metasploit',
        'powersploit', 'psexec', 'pwdump', 'fgdump', 'wce', 'gsecdump',
        'procdump', 'hashdump', 'netcat', 'ncat', 'lsass_dump',
    }

    # Exact suspicious Windows executable names (lowercase)
    SUSPICIOUS_WIN_EXES = {
        'nc.exe', 'ncat.exe', 'psexec.exe', 'psexec64.exe', 'wce.exe',
        'mimikatz.exe', 'pwdump.exe', 'fgdump.exe', 'gsecdump.exe',
        'procdump.exe', 'meterpreter.exe',
    }

    # Suspicious command-line fragments (lowercase match)
    SUSPICIOUS_CMDLINE_PATTERNS = [
        r'invoke-expression',
        r'iex\(',
        r'bypass',
        r'-encodedcommand',
        r'-enc ',
        r'downloadstring',
        r'-windowstyle hidden',
        r'-nop -w hidden',
        r'-noprofile',
        r'shellcode',
        r'invoke-mimikatz',
        r'invoke-shellcode',
        r'base64 -d',
        r'/dev/tcp/',
        r'/dev/udp/',
        r'certutil -decode',
        r'regsvr32 /s /n /u /i:http',
        r'mshta http',
        r'mshta ftp',
        r'bitsadmin /transfer',
        r'curl.*\|.*bash',
        r'wget.*\|.*bash',
        r'echo.*\|.*base64',
    ]
    _CMDLINE_RE = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_CMDLINE_PATTERNS]

    # Suspicious executable/path prefixes (lowercase)
    SUSPICIOUS_PATH_PATTERNS = [
        '/tmp/', '/dev/shm/', '/var/tmp/',
        '\\temp\\', '\\appdata\\local\\temp\\', '\\appdata\\roaming\\',
        '\\users\\public\\', 'recycle.bin', '\\windows\\debug\\',
        '\\windows\\tracing\\',
    ]

    # Commonly abused ports
    SUSPICIOUS_PORTS = {4444, 4445, 1337, 31337, 5555, 6666, 9999, 12345, 8888, 6667, 1234, 2222}

    # Loopback / link-local ranges to ignore for network alerts
    BENIGN_REMOTE_ADDRS = {'127.0.0.1', '::1', '0.0.0.0', ''}

    def __init__(self, db):
        self.db = db
        self.ioc_process_names: set = set()
        self.ioc_ports: set = set()
        self.ioc_ips: set = set()
        self.ioc_path_keywords: list = []
        self.ioc_hashes: set = set()
        self.reload_iocs()

    def reload_iocs(self):
        """Reload custom IOCs from the database."""
        try:
            iocs = self.db.get_iocs(active_only=True)
            self.ioc_process_names = set()
            self.ioc_ports = set()
            self.ioc_ips = set()
            self.ioc_path_keywords = []
            self.ioc_hashes = set()

            for ioc in iocs:
                t = ioc['ioc_type']
                v = ioc['value'].lower().strip()
                if t == 'process_name':
                    self.ioc_process_names.add(v)
                elif t == 'port':
                    try:
                        self.ioc_ports.add(int(v))
                    except ValueError:
                        pass
                elif t == 'ip':
                    self.ioc_ips.add(v)
                elif t == 'path_keyword':
                    self.ioc_path_keywords.append(v)
                elif t == 'hash':
                    self.ioc_hashes.add(v)

            logger.debug(
                "IOCs loaded: %d process names, %d ports, %d IPs, %d path kw, %d hashes",
                len(self.ioc_process_names), len(self.ioc_ports),
                len(self.ioc_ips), len(self.ioc_path_keywords), len(self.ioc_hashes)
            )
        except Exception as e:
            logger.error("Failed to reload IOCs: %s", e)

    # -------------------------------------------------------------------
    # Process check
    # -------------------------------------------------------------------

    def check_process(self, proc_info: dict) -> tuple[bool, list, str]:
        """
        Analyze a process for suspicious indicators.

        Args:
            proc_info: dict with keys: name, exe, cmdline, username, pid, ppid, status

        Returns:
            (is_suspicious: bool, reasons: list[str], severity: str)
        """
        reasons = []
        severity = 'low'

        name = (proc_info.get('name') or '').lower()
        exe = (proc_info.get('exe') or '').lower()
        cmdline = (proc_info.get('cmdline') or '').lower()
        username = (proc_info.get('username') or '').lower()

        # --- IOC checks (highest priority) ---
        for ioc_name in self.ioc_process_names:
            if ioc_name in name or ioc_name in exe:
                reasons.append(f'IOC match: process name "{ioc_name}"')
                severity = 'critical'

        # --- Hard-coded name heuristics ---
        for bad_name in self.SUSPICIOUS_PROCESS_NAMES:
            if bad_name in name or bad_name in exe:
                reasons.append(f'Suspicious process name pattern: "{bad_name}"')
                severity = _max_severity(severity, 'high')

        # --- Suspicious Windows EXE names ---
        exe_basename = exe.split('\\')[-1].split('/')[-1]
        if exe_basename in self.SUSPICIOUS_WIN_EXES:
            reasons.append(f'Suspicious executable: {exe_basename}')
            severity = _max_severity(severity, 'critical')

        # --- Command-line patterns ---
        if cmdline:
            for pattern in self._CMDLINE_RE:
                if pattern.search(cmdline):
                    reasons.append(f'Suspicious cmdline pattern: "{pattern.pattern}"')
                    severity = _max_severity(severity, 'high')

        # --- Execution from suspicious paths ---
        for path_pattern in self.SUSPICIOUS_PATH_PATTERNS:
            if path_pattern in exe or path_pattern in cmdline:
                reasons.append(f'Execution from suspicious path: "{path_pattern}"')
                severity = _max_severity(severity, 'medium')

        for kw in self.ioc_path_keywords:
            if kw in exe or kw in cmdline:
                reasons.append(f'IOC path keyword match: "{kw}"')
                severity = _max_severity(severity, 'high')

        # --- Root/SYSTEM spawning suspicious processes ---
        if (username in ('root', 'system', 'nt authority\\system')) and reasons:
            reasons.append('Process running as privileged user')
            severity = _max_severity(severity, 'high')

        is_suspicious = len(reasons) > 0
        return is_suspicious, reasons, severity

    # -------------------------------------------------------------------
    # Network check
    # -------------------------------------------------------------------

    def check_network_connection(self, conn_info: dict) -> tuple[bool, list, str]:
        """
        Analyze a network connection for suspicious indicators.

        Args:
            conn_info: dict with keys: pid, process_name, local_addr, local_port,
                       remote_addr, remote_port, status, protocol

        Returns:
            (is_suspicious: bool, reasons: list[str], severity: str)
        """
        reasons = []
        severity = 'low'

        remote_addr = (conn_info.get('remote_addr') or '').strip()
        remote_port = conn_info.get('remote_port')
        process_name = (conn_info.get('process_name') or '').lower()
        status = (conn_info.get('status') or '').upper()

        # Skip loopback / unbound
        if remote_addr in self.BENIGN_REMOTE_ADDRS or not remote_addr:
            return False, [], 'info'

        # Only check ESTABLISHED / SYN_SENT connections
        if status not in ('ESTABLISHED', 'SYN_SENT', 'CLOSE_WAIT', ''):
            return False, [], 'info'

        # --- IOC IP check ---
        if remote_addr.lower() in self.ioc_ips:
            reasons.append(f'IOC IP match: {remote_addr}')
            severity = 'critical'

        # --- IOC/heuristic port check ---
        if remote_port is not None:
            if remote_port in self.ioc_ports:
                reasons.append(f'IOC port match: {remote_port}')
                severity = _max_severity(severity, 'critical')
            elif remote_port in self.SUSPICIOUS_PORTS:
                reasons.append(f'Connection to suspicious port: {remote_port}')
                severity = _max_severity(severity, 'high')

        # --- Process name IOC ---
        for ioc_name in self.ioc_process_names:
            if ioc_name in process_name:
                reasons.append(f'IOC process match: {ioc_name}')
                severity = _max_severity(severity, 'critical')

        is_suspicious = len(reasons) > 0
        return is_suspicious, reasons, severity

    # -------------------------------------------------------------------
    # File event check
    # -------------------------------------------------------------------

    def check_file_event(self, file_info: dict) -> tuple[bool, list, str]:
        """
        Analyze a file system event for suspicious indicators.

        Args:
            file_info: dict with keys: event_type, path, hash_after, process_name

        Returns:
            (is_suspicious: bool, reasons: list[str], severity: str)
        """
        reasons = []
        severity = 'low'

        path = (file_info.get('path') or '').lower()
        event_type = (file_info.get('event_type') or '').lower()
        hash_after = (file_info.get('hash_after') or '').lower()
        process_name = (file_info.get('process_name') or '').lower()

        # --- IOC hash check ---
        if hash_after and hash_after in self.ioc_hashes:
            reasons.append(f'IOC hash match: {hash_after}')
            severity = 'critical'

        # --- Suspicious path keywords ---
        for path_pattern in self.SUSPICIOUS_PATH_PATTERNS:
            if path_pattern in path:
                reasons.append(f'File event in suspicious path: "{path_pattern}"')
                severity = _max_severity(severity, 'medium')

        for kw in self.ioc_path_keywords:
            if kw in path:
                reasons.append(f'IOC path keyword match: "{kw}"')
                severity = _max_severity(severity, 'high')

        # --- Suspicious file extensions in writable/temp areas ---
        EXEC_EXTENSIONS = {'.exe', '.dll', '.so', '.sh', '.ps1', '.bat', '.vbs',
                           '.js', '.hta', '.jar', '.py', '.rb', '.pl', '.elf'}
        ext = ''
        dot_idx = path.rfind('.')
        if dot_idx != -1:
            ext = path[dot_idx:]

        suspicious_paths_for_exec = ['/tmp/', '/dev/shm/', '\\temp\\', '\\appdata\\local\\temp\\']
        for sp in suspicious_paths_for_exec:
            if sp in path and ext in EXEC_EXTENSIONS:
                reasons.append(f'Executable file {event_type} in temp/suspicious path: {ext}')
                severity = _max_severity(severity, 'high')
                break

        # --- SSH key files modified ---
        if '/.ssh/' in path and event_type in ('modified', 'created'):
            reasons.append('SSH key file modified/created')
            severity = _max_severity(severity, 'medium')

        # --- Critical system file modifications ---
        CRITICAL_PATHS = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/hosts',
                          'c:\\windows\\system32\\drivers\\etc\\hosts']
        for cpath in CRITICAL_PATHS:
            if cpath in path:
                reasons.append(f'Critical system file modified: {cpath}')
                severity = _max_severity(severity, 'high')
                break

        is_suspicious = len(reasons) > 0
        return is_suspicious, reasons, severity


# -------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------

_SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical']


def _max_severity(a: str, b: str) -> str:
    """Return the higher-severity string of the two."""
    ai = _SEVERITY_ORDER.index(a) if a in _SEVERITY_ORDER else 0
    bi = _SEVERITY_ORDER.index(b) if b in _SEVERITY_ORDER else 0
    return _SEVERITY_ORDER[max(ai, bi)]
