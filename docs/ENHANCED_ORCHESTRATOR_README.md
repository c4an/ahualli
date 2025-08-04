# Enhanced Ahualli Internal Orchestrator

## Overview

The `ahualli_internal_orchestrator.py` has been enhanced with new attack techniques based on analysis of 359 conference presentations from DEF CON and TROOPERS. The new handlers implement techniques frequently mentioned in offensive security research.

## New Techniques Added

### 1. Enhanced ADCS Attacks (`--enable-adcs`)
**Based on**: DEF CON presentations and TROOPERS TR25_* analysis  
**Tools**: Certipy, whisker  
**Techniques**: ESC1-ESC8 certificate template abuse

- Comprehensive vulnerability scanning of AD Certificate Services
- Automated exploitation of vulnerable certificate templates
- Certificate request and enrollment abuse
- Domain escalation via certificate authentication

### 2. Enhanced BloodHound Collection (`--enable-enhanced-bh`)
**Based on**: Multiple DEF CON + TROOPERS presentations  
**Tools**: SharpHound, BloodHound Python, ROADtools integration

- Advanced LDAP enumeration with all collection methods
- Trust relationship mapping across forests
- Certificate template enumeration integration
- Enhanced data collection for attack path analysis

### 3. NTLM Coercion Attacks (`--enable-coercion`)
**Based on**: Multiple presentations mentioning NTLM relay techniques  
**Tools**: PetitPotam, Coercer, ntlmrelayx

- Multi-protocol NTLM coercion attacks
- Automated relay setup and execution
- Domain controller targeting
- Authentication forcing techniques

## Usage Examples

### Basic Enhanced Execution
```bash
python3 ahualli_internal_orchestrator.py \
  --graph-json offensive_workflow_ids.json \
  --dc-ip 192.168.56.10 --domain ACME.LOCAL \
  --targets 192.168.56.0/24 \
  --username 'acme\\audit' --password 'Summer2025!' \
  --out-dir runs/enhanced_run1 \
  --enable-adcs --enable-enhanced-bh --enable-coercion
```

### ADCS-Focused Attack
```bash
python3 ahualli_internal_orchestrator.py \
  --graph-json offensive_workflow_ids.json \
  --dc-ip 192.168.56.10 --domain ACME.LOCAL \
  --targets 192.168.56.0/24 \
  --username 'acme\\lowpriv' --password 'Password123!' \
  --out-dir runs/adcs_focused \
  --enable-adcs --enable-enhanced-bh
```

### Comprehensive Analysis
```bash
python3 ahualli_internal_orchestrator.py \
  --graph-json offensive_workflow_ids.json \
  --dc-ip 192.168.56.10 --domain ACME.LOCAL \
  --targets 192.168.56.0/24 \
  --username 'acme\\pentester' --password 'Complex!Pass123' \
  --out-dir runs/comprehensive \
  --enable-adcs --enable-enhanced-bh --enable-coercion
```

## Output Structure

The enhanced orchestrator creates additional output directories:

```
runs/enhanced_run1/
├── runner.log.jsonl                 # Execution log
├── runner_state.json               # Final state
├── adcs_attacks/                   # ADCS-specific outputs
│   ├── certipy_find_user.txt      # Vulnerability scan results
│   ├── certipy_req_user.txt       # Certificate requests
│   └── esc1_certificates/         # Retrieved certificates
├── bloodhound_data/               # Enhanced BloodHound data
│   ├── 20250804_bloodhound.zip    # Standard collection
│   ├── 20250804_trusts.zip        # Trust relationships
│   └── adcs_templates_user.json   # Certificate templates
├── ntlm_coercion/                 # Coercion attack results
│   ├── coercer_user.txt           # Coercion attempts
│   └── relay_results/             # NTLM relay outcomes
└── secretsdump/                   # Standard secretsdump output
```

## Prerequisites

### Required Tools
```bash
# ADCS attacks
pip install certipy-ad

# Enhanced BloodHound
pip install bloodhound-python

# NTLM coercion
git clone https://github.com/p0dalirius/Coercer.git
cd Coercer && pip install -r requirements.txt

# Standard tools (already required)
pip install impacket netexec
```

### PowerShell Modules (for Azure techniques)
```powershell
Install-Module AADInternals -Force
Install-Module ROADtools -Force
```

## Technique Mapping

Based on conference analysis, the techniques map to MITRE ATT&CK as follows:

| Technique | ATT&CK Tactic | ATT&CK Techniques |
|-----------|---------------|-------------------|
| Enhanced ADCS | Privilege Escalation | T1649 (Steal or Forge Authentication Certificates) |
| Enhanced BloodHound | Discovery | T1087 (Account Discovery), T1018 (Remote System Discovery) |
| NTLM Coercion | Credential Access | T1557 (Adversary-in-the-Middle) |

## Success Metrics

The enhanced orchestrator tracks additional success metrics:

- **ADCS vulnerabilities found**: Number of ESC1-ESC8 vulnerabilities discovered
- **Certificates obtained**: Successfully requested certificates for privilege escalation
- **Enhanced BloodHound data**: Additional trust and certificate data collected
- **Coercion attempts**: Successful NTLM authentication forcing

## Troubleshooting

### Common Issues

1. **Certipy not found**
   ```bash
   pip install certipy-ad
   # Ensure certipy binary is in PATH
   ```

2. **BloodHound Python errors**
   ```bash
   pip install bloodhound-python ldap3
   ```

3. **Coercer import errors**
   ```bash
   git clone https://github.com/p0dalirius/Coercer.git
   cd Coercer && pip install -e .
   ```

### Debug Mode
```bash
# Enable verbose logging for troubleshooting
python3 ahualli_internal_orchestrator.py [args] --verbose
```

## Integration with Original Pipeline

The enhanced techniques integrate seamlessly with the existing pipeline:

1. **Standard enumeration** (users, AS-REP roasting, Kerberoasting)
2. **Lateral movement** (NetExec, secretsdump)
3. **Certificate services** (existing certipy)
4. **DCSync** attempts
5. **🆕 Enhanced ADCS attacks** 
6. **🆕 Enhanced BloodHound collection**
7. **🆕 NTLM coercion attacks**

## Data Sources

This enhancement is based on analysis of:
- **359 conference presentations** from DEF CON (2021-2024) and TROOPERS (2025)
- **42 identified tools and techniques** from the knowledge base
- **Priority ranking** based on frequency of mention in presentations

The most frequently mentioned techniques were:
1. **ADCS Certificate Abuse** (Certipy) - 28 mentions
2. **BloodHound Enhanced Collection** - 7 mentions  
3. **NTLM Relay/Coercion** (Responder) - 7 mentions
4. **Azure/Entra ID Attacks** (AADInternals) - 5 mentions

This data-driven approach ensures the enhanced orchestrator implements the most relevant and current offensive techniques.