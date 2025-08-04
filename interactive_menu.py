#!/usr/bin/env python3
"""
Interactive Menu System for Ahualli Internal Orchestrator

Provides contextual technique selection based on current testing phase and state.
Replaces command-line flags with an intuitive menu-driven interface.
"""

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
import subprocess

class TestingPhase(Enum):
    """Testing phases that determine available techniques"""
    NO_CREDENTIALS = "no_credentials"
    INITIAL_ACCESS = "initial_access" 
    CREDENTIAL_DISCOVERY = "credential_discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"
    ADVANCED_TECHNIQUES = "advanced_techniques"

@dataclass
class TechniqueInfo:
    """Information about a penetration testing technique"""
    name: str
    description: str
    phase: TestingPhase
    prerequisites: List[str] = field(default_factory=list)
    success_rate: float = 0.7  # 0.0 to 1.0
    conference_mentions: int = 0
    tools_required: List[str] = field(default_factory=list)
    kali_available: bool = True
    estimated_duration: str = "10-30 minutes"
    risk_level: str = "Medium"  # Low, Medium, High
    function_name: str = ""

@dataclass 
class TestingState:
    """Current state of the penetration test"""
    has_credentials: bool = False
    credential_count: int = 0
    admin_hosts: List[str] = field(default_factory=list)
    discovered_hosts: List[str] = field(default_factory=list)
    phase: TestingPhase = TestingPhase.NO_CREDENTIALS
    previous_techniques: List[str] = field(default_factory=list)
    domain: str = ""
    dc_ip: str = ""
    targets: str = ""

class InteractiveMenu:
    """Interactive menu system for technique selection"""
    
    def __init__(self):
        self.techniques = self._initialize_techniques()
        self.state = TestingState()
        
    def _initialize_techniques(self) -> Dict[str, TechniqueInfo]:
        """Initialize all available techniques with metadata"""
        techniques = {}
        
        # === CREDENTIAL ACQUISITION TECHNIQUES ===
        techniques["enhanced_network_discovery"] = TechniqueInfo(
            name="Enhanced Network Discovery",
            description="IPv6, mDNS, and LLMNR enumeration to find hidden hosts",
            phase=TestingPhase.NO_CREDENTIALS,
            success_rate=0.8,
            conference_mentions=12,
            tools_required=["nmap", "avahi-browse", "responder"],
            estimated_duration="5-15 minutes",
            risk_level="Low",
            function_name="enhanced_network_discovery"
        )
        
        techniques["ldap_credentials"] = TechniqueInfo(
            name="LDAP Credential Discovery", 
            description="Anonymous LDAP enumeration and password mining from descriptions",
            phase=TestingPhase.NO_CREDENTIALS,
            success_rate=0.6,
            conference_mentions=8,
            tools_required=["ldapsearch", "enum4linux"],
            estimated_duration="10-20 minutes",
            risk_level="Low",
            function_name="ldap_credential_discovery"
        )
        
        techniques["responder_attacks"] = TechniqueInfo(
            name="Advanced Responder Attacks",
            description="LLMNR/NBT-NS poisoning with hash capture and cracking",
            phase=TestingPhase.NO_CREDENTIALS,
            success_rate=0.7,
            conference_mentions=17,
            tools_required=["responder", "hashcat", "john"],
            estimated_duration="15-30 minutes", 
            risk_level="Medium",
            function_name="advanced_responder_attacks"
        )
        
        techniques["config_harvesting"] = TechniqueInfo(
            name="Configuration Credential Harvesting",
            description="Extract credentials from web configs and database connection strings",
            phase=TestingPhase.NO_CREDENTIALS,
            prerequisites=["discovered_hosts"],
            success_rate=0.5,
            conference_mentions=6,
            tools_required=["smbclient", "curl", "requests"],
            estimated_duration="10-25 minutes",
            risk_level="Low", 
            function_name="configuration_credential_harvesting"
        )
        
        techniques["internal_phishing"] = TechniqueInfo(
            name="Internal Phishing Setup",
            description="Deploy internal phishing infrastructure for credential capture",
            phase=TestingPhase.NO_CREDENTIALS,
            success_rate=0.4,
            conference_mentions=5,
            tools_required=["evilginx2", "apache2"],
            estimated_duration="30-60 minutes",
            risk_level="High",
            function_name="internal_phishing_setup"
        )
        
        # === STANDARD ENUMERATION ===
        techniques["asrep_roasting"] = TechniqueInfo(
            name="AS-REP Roasting",
            description="Find users without Kerberos pre-authentication and crack hashes",
            phase=TestingPhase.CREDENTIAL_DISCOVERY,
            success_rate=0.6,
            conference_mentions=15,
            tools_required=["impacket-GetNPUsers", "hashcat"],
            estimated_duration="10-20 minutes",
            risk_level="Low",
            function_name="asrep_roast"
        )
        
        techniques["kerberoasting"] = TechniqueInfo(
            name="Kerberoasting",
            description="Request service tickets and crack service account passwords",
            phase=TestingPhase.CREDENTIAL_DISCOVERY,
            prerequisites=["valid_credentials"],
            success_rate=0.7,
            conference_mentions=18,
            tools_required=["impacket-GetUserSPNs", "hashcat"],
            estimated_duration="15-30 minutes",
            risk_level="Low",
            function_name="kerberoast"
        )
        
        # === LATERAL MOVEMENT ===
        techniques["netexec_sweep"] = TechniqueInfo(
            name="NetExec Admin Sweep",
            description="Find hosts where current credentials have local admin access",
            phase=TestingPhase.LATERAL_MOVEMENT,
            prerequisites=["valid_credentials"],
            success_rate=0.8,
            conference_mentions=10,
            tools_required=["netexec"],
            estimated_duration="5-15 minutes",
            risk_level="Medium",
            function_name="netexec_admin_sweep"
        )
        
        techniques["secretsdump"] = TechniqueInfo(
            name="Secretsdump Credential Extraction",
            description="Extract SAM/LSA/NTDS secrets from compromised hosts",
            phase=TestingPhase.LATERAL_MOVEMENT,
            prerequisites=["admin_access"],
            success_rate=0.9,
            conference_mentions=22,
            tools_required=["impacket-secretsdump"],
            estimated_duration="10-20 minutes",
            risk_level="High",
            function_name="secretsdump_on_admin_hosts"
        )
        
        # === PRIVILEGE ESCALATION ===
        techniques["adcs_basic"] = TechniqueInfo(
            name="Basic ADCS Certificate Attacks",
            description="Find and exploit certificate template vulnerabilities (ESC1/ESC8)",
            phase=TestingPhase.PRIVILEGE_ESCALATION,
            prerequisites=["valid_credentials"],
            success_rate=0.5,
            conference_mentions=13,
            tools_required=["certipy-ad"],
            estimated_duration="15-30 minutes",
            risk_level="Medium",
            function_name="certipy_find_and_attempt"
        )
        
        techniques["dcsync"] = TechniqueInfo(
            name="DCSync Attack",
            description="Dump domain hashes using replication privileges",
            phase=TestingPhase.PRIVILEGE_ESCALATION,
            prerequisites=["replication_rights"],
            success_rate=0.9,
            conference_mentions=25,
            tools_required=["impacket-secretsdump"],
            estimated_duration="5-10 minutes",
            risk_level="High",
            function_name="dcsync_if_possible"
        )
        
        # === ADVANCED TECHNIQUES ===
        techniques["enhanced_adcs"] = TechniqueInfo(
            name="Enhanced ADCS Attacks",
            description="Advanced certificate template abuse (ESC1-ESC8, web enrollment)",
            phase=TestingPhase.ADVANCED_TECHNIQUES,
            prerequisites=["valid_credentials"],
            success_rate=0.6,
            conference_mentions=11,
            tools_required=["certipy-ad", "impacket"],
            estimated_duration="20-45 minutes",
            risk_level="High",
            function_name="enhanced_adcs_attack"
        )
        
        techniques["enhanced_bloodhound"] = TechniqueInfo(
            name="Enhanced BloodHound Collection",
            description="Comprehensive AD enumeration with trust relationships",
            phase=TestingPhase.ADVANCED_TECHNIQUES,
            prerequisites=["valid_credentials"],
            success_rate=0.9,
            conference_mentions=24,
            tools_required=["bloodhound-python", "neo4j"],
            estimated_duration="15-30 minutes",
            risk_level="Low",
            function_name="enhanced_bloodhound_collection"
        )
        
        techniques["ntlm_coercion"] = TechniqueInfo(
            name="NTLM Coercion Attacks",
            description="Force authentication and capture/relay NTLM hashes",
            phase=TestingPhase.ADVANCED_TECHNIQUES,
            prerequisites=["valid_credentials"],
            success_rate=0.7,
            conference_mentions=9,
            tools_required=["impacket", "responder"],
            estimated_duration="20-40 minutes",
            risk_level="High",
            function_name="ntlm_coercion_attacks"
        )
        
        return techniques
    
    def update_state(self, **kwargs):
        """Update testing state based on results"""
        for key, value in kwargs.items():
            if hasattr(self.state, key):
                setattr(self.state, key, value)
        
        # Auto-update phase based on state
        if self.state.credential_count > 0:
            if self.state.phase == TestingPhase.NO_CREDENTIALS:
                self.state.phase = TestingPhase.LATERAL_MOVEMENT
        
        if self.state.admin_hosts:
            if self.state.phase == TestingPhase.LATERAL_MOVEMENT:
                self.state.phase = TestingPhase.PRIVILEGE_ESCALATION
    
    def get_available_techniques(self, current_phase: Optional[TestingPhase] = None) -> List[TechniqueInfo]:
        """Get techniques available for current phase"""
        if current_phase is None:
            current_phase = self.state.phase
        
        available = []
        for technique in self.techniques.values():
            # Check if technique matches current phase
            if technique.phase != current_phase:
                continue
                
            # Check prerequisites
            if not self._check_prerequisites(technique):
                continue
                
            # Skip if already executed
            if technique.name in self.state.previous_techniques:
                continue
                
            available.append(technique)
        
        # Sort by success rate and conference mentions
        available.sort(key=lambda t: (t.success_rate, t.conference_mentions), reverse=True)
        return available
    
    def _check_prerequisites(self, technique: TechniqueInfo) -> bool:
        """Check if technique prerequisites are met"""
        for prereq in technique.prerequisites:
            if prereq == "valid_credentials" and not self.state.has_credentials:
                return False
            elif prereq == "admin_access" and not self.state.admin_hosts:
                return False
            elif prereq == "discovered_hosts" and not self.state.discovered_hosts:
                return False
            elif prereq == "replication_rights":
                # This would need to be determined by previous enumeration
                # For now, assume we need to try to find out
                continue
        return True
    
    def get_recommendations(self, limit: int = 3) -> List[Tuple[TechniqueInfo, str]]:
        """Get top technique recommendations with reasoning"""
        available = self.get_available_techniques()
        recommendations = []
        
        for technique in available[:limit]:
            reasoning = self._generate_reasoning(technique)
            recommendations.append((technique, reasoning))
        
        return recommendations
    
    def _generate_reasoning(self, technique: TechniqueInfo) -> str:
        """Generate reasoning for why this technique is recommended"""
        reasons = []
        
        if technique.success_rate > 0.8:
            reasons.append("high success rate")
        elif technique.success_rate > 0.6:
            reasons.append("good success rate")
        
        if technique.conference_mentions > 15:
            reasons.append("frequently mentioned in conferences")
        elif technique.conference_mentions > 10:
            reasons.append("well-documented technique")
        
        if technique.risk_level == "Low":
            reasons.append("low risk")
        elif technique.risk_level == "Medium":
            reasons.append("moderate risk")
        
        if not technique.prerequisites:
            reasons.append("no prerequisites needed")
        
        if self.state.phase == TestingPhase.NO_CREDENTIALS:
            reasons.append("essential for initial access")
        
        return f"Recommended because: {', '.join(reasons)}"
    
    def display_main_menu(self):
        """Display the main interactive menu"""
        while True:
            self._clear_screen()
            self._display_header()
            self._display_state_summary()
            
            print("\n🎯 TECHNIQUE SELECTION MENU")
            print("=" * 50)
            
            # Show current phase and available techniques
            available = self.get_available_techniques()
            recommendations = self.get_recommendations()
            
            if not available:
                print("❌ No techniques available for current phase.")
                print("Consider moving to next phase or updating state.")
                input("\nPress Enter to continue...")
                continue
            
            # Display recommendations first
            if recommendations:
                print("\n⭐ TOP RECOMMENDATIONS:")
                for i, (technique, reasoning) in enumerate(recommendations, 1):
                    risk_emoji = {"Low": "🟢", "Medium": "🟡", "High": "🔴"}[technique.risk_level]
                    print(f"  {i}. {technique.name} {risk_emoji}")
                    print(f"     {reasoning}")
                    print(f"     Duration: {technique.estimated_duration} | Tools: {', '.join(technique.tools_required[:3])}")
            
            # Display all available techniques
            print(f"\n📋 ALL AVAILABLE TECHNIQUES ({self.state.phase.value.replace('_', ' ').title()}):")
            for i, technique in enumerate(available, 1):
                risk_emoji = {"Low": "🟢", "Medium": "🟡", "High": "🔴"}[technique.risk_level]
                star = "⭐" if i <= 3 else "  "
                print(f"  {star}{i:2d}. {technique.name} {risk_emoji}")
                print(f"       {technique.description}")
            
            print(f"\n🔧 OTHER OPTIONS:")
            print(f"  {len(available) + 1:2d}. Update testing state")
            print(f"  {len(available) + 2:2d}. Change testing phase")  
            print(f"  {len(available) + 3:2d}. View technique details")
            print(f"  {len(available) + 4:2d}. Exit")
            
            # Get user selection
            try:
                choice = input(f"\nSelect technique (1-{len(available) + 4}): ").strip()
                if not choice.isdigit():
                    continue
                    
                choice_num = int(choice)
                
                if 1 <= choice_num <= len(available):
                    selected_technique = available[choice_num - 1]
                    return selected_technique
                elif choice_num == len(available) + 1:
                    self._update_state_menu()
                elif choice_num == len(available) + 2:
                    self._change_phase_menu()
                elif choice_num == len(available) + 3:
                    self._view_technique_details(available)
                elif choice_num == len(available) + 4:
                    return None
                    
            except (ValueError, KeyboardInterrupt):
                continue
    
    def _display_header(self):
        """Display the application header"""
        print("🛡️  AHUALLI INTERACTIVE PENETRATION TESTING ORCHESTRATOR")
        print("=" * 60)
    
    def _display_state_summary(self):
        """Display current testing state summary"""
        print(f"\n📊 CURRENT STATE:")
        print(f"   Phase: {self.state.phase.value.replace('_', ' ').title()}")
        print(f"   Credentials: {self.state.credential_count} accounts")
        print(f"   Admin Hosts: {len(self.state.admin_hosts)} systems")
        print(f"   Discovered Hosts: {len(self.state.discovered_hosts)} systems") 
        print(f"   Previous Techniques: {len(self.state.previous_techniques)} executed")
        
        if self.state.domain:
            print(f"   Target Domain: {self.state.domain}")
        if self.state.dc_ip:
            print(f"   Domain Controller: {self.state.dc_ip}")
    
    def _clear_screen(self):
        """Clear the terminal screen"""
        os.system('clear' if os.name == 'posix' else 'cls')
    
    def _update_state_menu(self):
        """Menu for updating testing state"""
        print("\n🔧 UPDATE TESTING STATE")
        print("=" * 30)
        
        try:
            creds = input(f"Number of valid credentials [{self.state.credential_count}]: ").strip()
            if creds:
                self.state.credential_count = int(creds)
                self.state.has_credentials = self.state.credential_count > 0
            
            admin_hosts = input(f"Number of admin hosts [{len(self.state.admin_hosts)}]: ").strip()
            if admin_hosts:
                count = int(admin_hosts)
                self.state.admin_hosts = [f"host{i}" for i in range(count)]
            
            discovered = input(f"Number of discovered hosts [{len(self.state.discovered_hosts)}]: ").strip()
            if discovered:
                count = int(discovered)
                self.state.discovered_hosts = [f"192.168.1.{i}" for i in range(1, count + 1)]
            
            # Auto-update phase based on new state
            if self.state.credential_count > 0 and self.state.phase == TestingPhase.NO_CREDENTIALS:
                self.state.phase = TestingPhase.LATERAL_MOVEMENT
                print("✅ Phase automatically updated to Lateral Movement")
            
            if self.state.admin_hosts and self.state.phase == TestingPhase.LATERAL_MOVEMENT:
                self.state.phase = TestingPhase.PRIVILEGE_ESCALATION
                print("✅ Phase automatically updated to Privilege Escalation")
                
        except ValueError:
            print("❌ Invalid input")
        
        input("\nPress Enter to continue...")
    
    def _change_phase_menu(self):
        """Menu for manually changing testing phase"""
        print("\n🎯 CHANGE TESTING PHASE")
        print("=" * 25)
        
        phases = list(TestingPhase)
        for i, phase in enumerate(phases, 1):
            current = "👉" if phase == self.state.phase else "  "
            print(f"{current} {i}. {phase.value.replace('_', ' ').title()}")
        
        try:
            choice = input(f"\nSelect phase (1-{len(phases)}): ").strip()
            if choice.isdigit():
                choice_num = int(choice)
                if 1 <= choice_num <= len(phases):
                    self.state.phase = phases[choice_num - 1]
                    print(f"✅ Phase changed to {self.state.phase.value.replace('_', ' ').title()}")
        except ValueError:
            print("❌ Invalid selection")
        
        input("\nPress Enter to continue...")
    
    def _view_technique_details(self, available_techniques: List[TechniqueInfo]):
        """Show detailed information about techniques"""
        print("\n📖 TECHNIQUE DETAILS")
        print("=" * 25)
        
        for i, technique in enumerate(available_techniques, 1):
            print(f"{i:2d}. {technique.name}")
        
        try:
            choice = input(f"\nView details for technique (1-{len(available_techniques)}): ").strip()
            if choice.isdigit():
                choice_num = int(choice)
                if 1 <= choice_num <= len(available_techniques):
                    technique = available_techniques[choice_num - 1]
                    self._display_technique_details(technique)
        except ValueError:
            print("❌ Invalid selection")
        
        input("\nPress Enter to continue...")
    
    def _display_technique_details(self, technique: TechniqueInfo):
        """Display detailed information about a specific technique"""
        risk_colors = {"Low": "🟢", "Medium": "🟡", "High": "🔴"}
        
        print(f"\n📋 {technique.name}")
        print("=" * len(technique.name))
        print(f"Description: {technique.description}")
        print(f"Phase: {technique.phase.value.replace('_', ' ').title()}")
        print(f"Success Rate: {technique.success_rate:.1%}")
        print(f"Conference Mentions: {technique.conference_mentions}")
        print(f"Risk Level: {risk_colors[technique.risk_level]} {technique.risk_level}")
        print(f"Estimated Duration: {technique.estimated_duration}")
        
        if technique.prerequisites:
            print(f"Prerequisites: {', '.join(technique.prerequisites)}")
        
        if technique.tools_required:
            print(f"Tools Required: {', '.join(technique.tools_required)}")
            
            # Check tool availability
            missing_tools = []
            for tool in technique.tools_required:
                if not self._check_tool_available(tool):
                    missing_tools.append(tool)
            
            if missing_tools:
                print(f"⚠️  Missing tools: {', '.join(missing_tools)}")
            else:
                print("✅ All required tools available")
    
    def _check_tool_available(self, tool: str) -> bool:
        """Check if a tool is available on the system"""
        try:
            subprocess.run(['which', tool], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

def create_interactive_session(domain: str, dc_ip: str, targets: str) -> InteractiveMenu:
    """Create and initialize an interactive menu session"""
    menu = InteractiveMenu()
    menu.update_state(
        domain=domain,
        dc_ip=dc_ip, 
        targets=targets
    )
    return menu

if __name__ == "__main__":
    # Test the interactive menu
    menu = create_interactive_session("ACME.LOCAL", "192.168.1.10", "192.168.1.0/24")
    
    while True:
        selected = menu.display_main_menu()
        if selected is None:
            break
        
        print(f"\n✅ Selected: {selected.name}")
        print(f"Function to call: {selected.function_name}")
        menu.state.previous_techniques.append(selected.name)
        
        # Simulate some results for demo
        if "credential" in selected.name.lower():
            menu.update_state(credential_count=menu.state.credential_count + 2)
        elif "network" in selected.name.lower():
            menu.update_state(discovered_hosts=["192.168.1.100", "192.168.1.101"])
        
        input("\nPress Enter to continue...")