# Interactive Menu System Guide

## 🎯 Overview

The Ahualli Interactive Menu System replaces command-line flags with an intuitive, contextual technique selection interface. It provides intelligent recommendations based on your current testing phase and automatically updates available techniques as you progress.

## 🌟 Key Features

### 📊 Contextual Technique Selection
- **Phase-aware recommendations** - Only shows techniques relevant to your current testing phase
- **Prerequisites checking** - Automatically filters techniques based on available resources
- **Success rate indicators** - Shows probability of success based on conference data
- **Risk level warnings** - Clear indicators of technique risk levels

### 🧠 Intelligent Recommendations  
- **Conference validation** - Techniques ranked by frequency in security presentations
- **Success probability** - Based on analysis of 359 conference presentations
- **State-based filtering** - Techniques adapt based on discovered credentials and hosts
- **Real-time updates** - Menu updates as you progress through the test

### ⚡ User Experience
- **Clean terminal interface** - Clear menus with color coding and emojis
- **Detailed technique information** - Comprehensive descriptions, tools, and duration estimates
- **Execution confirmation** - Prevents accidental technique execution
- **Real-time feedback** - Shows results and updates state immediately

## 🚀 Quick Start

### Interactive Mode (Recommended)
```bash
python3 ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --out-dir runs/interactive_test
```

### Legacy Mode (Automated)  
```bash
python3 ahualli_internal_orchestrator_interactive.py \
  --graph-json offensive_workflow_ids.json \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --username user --password pass --out-dir runs/legacy_test \
  --enable-adcs --enable-enhanced-bh
```

## 📋 Interactive Menu Interface

### Main Menu Structure
```
🛡️  AHUALLI INTERACTIVE PENETRATION TESTING ORCHESTRATOR
==========================================================

📊 CURRENT STATE:
   Phase: No Credentials
   Credentials: 0 accounts
   Admin Hosts: 0 systems
   Discovered Hosts: 0 systems
   Previous Techniques: 0 executed
   Target Domain: ACME.LOCAL
   Domain Controller: 192.168.1.10

🎯 TECHNIQUE SELECTION MENU
==================================================

⭐ TOP RECOMMENDATIONS:
  1. Enhanced Network Discovery 🟢
     Recommended because: high success rate, frequently mentioned in conferences, low risk, no prerequisites needed
     Duration: 5-15 minutes | Tools: nmap, avahi-browse, responder

  2. LDAP Credential Discovery 🟢
     Recommended because: good success rate, well-documented technique, low risk, no prerequisites needed
     Duration: 10-20 minutes | Tools: ldapsearch, enum4linux

📋 ALL AVAILABLE TECHNIQUES (No Credentials):
   ⭐ 1. Enhanced Network Discovery 🟢
       IPv6, mDNS, and LLMNR enumeration to find hidden hosts
   ⭐ 2. LDAP Credential Discovery 🟢
       Anonymous LDAP enumeration and password mining from descriptions
   ⭐ 3. Advanced Responder Attacks 🟡
       LLMNR/NBT-NS poisoning with hash capture and cracking
      4. AS-REP Roasting 🟢
       Find users without Kerberos pre-authentication and crack hashes
      5. Configuration Credential Harvesting 🟢
       Extract credentials from web configs and database connection strings

🔧 OTHER OPTIONS:
   6. Update testing state
   7. Change testing phase
   8. View technique details
   9. Exit

Select technique (1-9): 
```

## 🎭 Testing Phases

The interactive system organizes techniques into contextual phases:

### 1. 🔍 No Credentials Phase
**Goal**: Obtain initial access credentials
- Enhanced Network Discovery
- LDAP Credential Discovery  
- Advanced Responder Attacks
- Configuration Credential Harvesting
- Internal Phishing Setup
- AS-REP Roasting

### 2. 🎯 Credential Discovery Phase
**Goal**: Expand credential collection
- Kerberoasting
- AS-REP Roasting (with user list)
- Hash cracking and validation

### 3. 🌐 Lateral Movement Phase  
**Goal**: Find admin access and spread laterally
- NetExec Admin Sweep
- SMB enumeration with credentials
- Service enumeration

### 4. ⬆️ Privilege Escalation Phase
**Goal**: Gain higher privileges
- Secretsdump on admin hosts
- Basic ADCS certificate attacks
- DCSync attempts

### 5. 🚀 Advanced Techniques Phase
**Goal**: Deploy sophisticated attack techniques
- Enhanced ADCS attacks (ESC1-ESC8)
- Enhanced BloodHound collection
- NTLM coercion attacks
- Trust relationship abuse

## 📊 Technique Information

Each technique includes comprehensive metadata:

### 🎯 Core Information
- **Name**: Clear, descriptive technique name
- **Description**: What the technique does and why it's useful  
- **Phase**: Which testing phase it belongs to
- **Prerequisites**: What resources are needed (credentials, hosts, etc.)

### 📈 Success Metrics
- **Success Rate**: Historical success probability (0.0 to 1.0)
- **Conference Mentions**: Number of times mentioned in security conferences
- **Estimated Duration**: Expected time to complete
- **Risk Level**: Low 🟢 / Medium 🟡 / High 🔴

### 🛠️ Technical Details
- **Tools Required**: List of tools needed (automatically checked for availability)
- **Kali Compatibility**: Whether technique works on Kali Linux
- **Function Name**: Internal function that will be executed

## 🔧 State Management

The interactive system automatically tracks your testing progress:

### 📊 Automatic State Updates
- **Credential Discovery**: Updates when new credentials are found
- **Host Discovery**: Tracks discovered hosts and services
- **Phase Progression**: Automatically advances phases when prerequisites are met
- **Technique History**: Prevents re-execution of completed techniques

### 🎛️ Manual State Control
- **Update Testing State**: Manually adjust credential/host counts
- **Change Testing Phase**: Override automatic phase detection
- **View Execution History**: See all previously executed techniques

## 💡 Intelligent Recommendations

The recommendation engine considers multiple factors:

### 🎯 Recommendation Criteria
1. **Success Rate**: Historical effectiveness of the technique
2. **Conference Validation**: Frequency mentioned in security research
3. **Current Phase**: Techniques appropriate for testing stage
4. **Prerequisites**: Whether required resources are available
5. **Risk Assessment**: Balance effectiveness with operational security

### ⭐ Recommendation Examples
```
Enhanced Network Discovery 🟢
Recommended because: high success rate, frequently mentioned in conferences, low risk, no prerequisites needed

LDAP Credential Discovery 🟢  
Recommended because: good success rate, well-documented technique, low risk, essential for initial access

Advanced Responder Attacks 🟡
Recommended because: high success rate, frequently mentioned in conferences, moderate risk
```

## 🛡️ Safety Features

### ⚠️ Risk Management
- **Risk Level Indicators**: Clear visual indicators (🟢🟡🔴)
- **Execution Confirmation**: Required confirmation before running techniques
- **Duration Estimates**: Know time commitment before starting
- **Prerequisite Validation**: Prevents techniques from failing due to missing requirements

### 📋 Tool Verification
- **Automatic Tool Checking**: Verifies required tools are installed
- **Missing Tool Warnings**: Clear notifications of missing dependencies
- **Kali Linux Optimization**: Optimized for standard Kali installations

## 📁 Output and Logging

### 📊 Comprehensive Logging
- **JSONL Logs**: Machine-readable execution logs in `runner.log.jsonl`
- **State Persistence**: Current state saved in `runner_state.json`
- **Technique Outputs**: Individual technique results in organized directories
- **Credential Tracking**: Secure storage of discovered credentials

### 📈 Real-time Feedback
- **Progress Updates**: Live updates during technique execution
- **Result Summaries**: Immediate feedback on technique success/failure
- **State Changes**: Visual indication when testing state updates
- **Credential Notifications**: Immediate notification of new credential discoveries

## 🎯 Best Practices

### 🚀 Recommended Workflow
1. **Start Interactive Mode**: Use `--interactive` flag for guided experience
2. **Follow Recommendations**: Trust the algorithm's technique suggestions
3. **Progress Systematically**: Complete phases in order for best results
4. **Monitor State**: Pay attention to state updates and phase transitions
5. **Review Results**: Check logs and outputs after each technique

### ⚡ Efficiency Tips
- **Batch Related Techniques**: Execute complementary techniques together
- **Monitor Duration**: Use estimated durations for time planning
- **Check Prerequisites**: Ensure requirements are met before execution
- **Update State Manually**: Correct state if automatic detection fails

## 🔍 Troubleshooting

### ❌ Common Issues

**Menu Not Displaying Properly**
```bash
# Ensure terminal supports UTF-8 and colors
export LANG=en_US.UTF-8
export TERM=xterm-256color
```

**Missing Tool Errors**
```bash
# Install missing tools on Kali
sudo apt update && sudo apt install -y responder enum4linux ldap-utils nmap avahi-utils

# Install Python security tools
pip install impacket netexec certipy-ad
```

**No Techniques Available**
- Check if you're in the correct testing phase
- Verify prerequisites are met (credentials, discovered hosts)
- Update testing state manually if automatic detection failed

**Execution Failures**
- Verify network connectivity to targets
- Check tool permissions (some require sudo)
- Review technique logs for specific error messages

### 🆘 Getting Help

**Interactive Help**
- Use "View technique details" option for comprehensive information
- Check technique prerequisites and tool requirements
- Review execution logs for debugging information

**Command Line Help**
```bash
python3 ahualli_internal_orchestrator_interactive.py --help
```

## 🎉 Advanced Usage

### 🔗 Integration with Legacy Mode
The interactive system maintains full compatibility with legacy automation:

```bash
# Run interactive session first
python3 ahualli_internal_orchestrator_interactive.py --interactive \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --out-dir runs/interactive

# Then use discovered credentials in legacy mode
python3 ahualli_internal_orchestrator_interactive.py \
  --graph-json offensive_workflow_ids.json \
  --dc-ip 192.168.1.10 --domain ACME.LOCAL --targets 192.168.1.0/24 \
  --username discovered_user --password discovered_pass \
  --out-dir runs/followup_legacy \
  --enable-adcs --enable-enhanced-bh
```

### 🎛️ Customization Options
The interactive system can be customized by modifying `interactive_menu.py`:

- **Add New Techniques**: Extend the `_initialize_techniques()` method
- **Modify Recommendations**: Adjust the `_generate_reasoning()` logic  
- **Change Phase Progression**: Update the `update_state()` phase transitions
- **Customize Interface**: Modify display functions for different terminal environments

---

**🎯 Key Advantage**: The interactive menu system transforms penetration testing from a complex command-line process into an intuitive, guided experience that adapts to your testing progress and provides intelligent recommendations based on real-world security research data.

**✨ Result**: Faster technique selection, reduced errors, better testing coverage, and more effective penetration tests through contextual intelligence.