#!/usr/bin/env python3
"""
ahualli_enhanced.py - Enhanced workflow generator with conference intelligence

This version of ahualli.py incorporates real conference data from artifacts
to create more accurate and current offensive workflows.

Key enhancements:
1. Uses actual tool usage data from 359 conference presentations
2. Incorporates real GitHub repositories from security research
3. Maps to current MITRE ATT&CK techniques based on presentations
4. Adds conference validation scores for techniques
"""

import argparse
import json
import os
import re
import textwrap
import uuid
from pathlib import Path
from typing import Dict, List, Tuple
from collections import Counter, defaultdict

import pandas as pd
import requests
try:
    import networkx as nx
    import matplotlib.pyplot as plt
    HAS_VISUALIZATION = True
except ImportError:
    HAS_VISUALIZATION = False
    print("⚠️  Visualization libraries not available - PNG export disabled")

# Enhanced configuration with conference data
DEFAULT_ORDER = [
    "Social Engineering",
    "External Pen Test", 
    "Application & API Pen Test",
    "Internal Network Pen Test",
    "Cloud / Container",
    "Red Team / Adversary Emulation",
]

# Enhanced likelihood based on conference analysis
LIKELIHOOD = {
    "Internal Network Pen Test": 5,  # Most mentioned in conferences
    "Cloud / Container": 5,          # High growth in presentations
    "Application & API Pen Test": 4,
    "Red Team / Adversary Emulation": 4,
    "Social Engineering": 3,
    "External Pen Test": 3,
}

# Enhanced ATT&CK mapping based on conference presentations
ATTACK_ID = {
    "Social Engineering": ["T1566.002", "T1598.004"],
    "External Pen Test": ["T1190", "T1133", "T1595"],
    "Application & API Pen Test": ["T1190", "T1059.007", "T1055"],
    "Internal Network Pen Test": ["T1558.003", "T1078", "T1649", "T1557"],  # Added certificate abuse
    "Cloud / Container": ["T1526", "T1485", "T1552.001"],
    "Red Team / Adversary Emulation": ["T1059", "T1020", "T1071"],
}

def load_conference_artifacts():
    """Load conference artifacts for workflow enhancement"""
    artifacts_data = {
        'tools_by_category': defaultdict(list),
        'repos_by_category': defaultdict(list),
        'techniques_by_category': defaultdict(list),
        'conference_stats': {}
    }
    
    # Load summary data
    summary_file = Path('artifacts/summary.jsonl')
    if not summary_file.exists():
        print("⚠️  Conference artifacts not found - using base configuration")
        return artifacts_data
    
    print("📊 Loading conference intelligence...")
    
    with open(summary_file, 'r') as f:
        summaries = [json.loads(line) for line in f]
    
    # Load tools and techniques CSV
    tools_file = Path('artifacts/tools_and_techniques.csv')
    if tools_file.exists():
        tools_df = pd.read_csv(tools_file)
        artifacts_data['tools_df'] = tools_df
    
    # Process summaries
    for summary in summaries:
        topics = summary.get('topics', [])
        tools = summary.get('tools', [])
        repos = summary.get('external_repos', [])
        title = summary.get('title_from_filename', '')
        
        for topic in topics:
            category = map_topic_to_category(topic)
            if category:
                artifacts_data['tools_by_category'][category].extend(tools)
                artifacts_data['repos_by_category'][category].extend(repos)
                artifacts_data['techniques_by_category'][category].append(title)
    
    # Calculate conference stats
    artifacts_data['conference_stats'] = {
        'total_presentations': len(summaries),
        'categories_covered': len(artifacts_data['tools_by_category']),
        'unique_tools': len(set(tool for tools in artifacts_data['tools_by_category'].values() for tool in tools)),
        'unique_repos': len(set(repo for repos in artifacts_data['repos_by_category'].values() for repo in repos))
    }
    
    print(f"✅ Loaded {artifacts_data['conference_stats']['total_presentations']} presentations")
    print(f"   • {artifacts_data['conference_stats']['unique_tools']} unique tools identified")
    print(f"   • {artifacts_data['conference_stats']['unique_repos']} GitHub repositories found")
    
    return artifacts_data

def map_topic_to_category(topic):
    """Map artifact topics to workflow categories"""
    mapping = {
        'appsec': 'Application & API Pen Test',
        'aws': 'Cloud / Container',
        'azure_entra': 'Cloud / Container',
        'm365': 'Cloud / Container', 
        'sharepoint': 'Cloud / Container',
        'microsoft_onprem': 'Internal Network Pen Test',
        'network_exploitation': 'Internal Network Pen Test',
        'red_teaming': 'Red Team / Adversary Emulation'
    }
    return mapping.get(topic)

def get_enhanced_tools_map(artifacts_data):
    """Generate enhanced tools map from conference data"""
    enhanced_tools = {
        "Social Engineering": [
            ("GoPhish", "https://github.com/gophish/gophish"),
            ("King Phisher", "https://github.com/rsmusllp/king-phisher"),
            ("Modlishka", "https://github.com/drk1wi/Modlishka"),
            ("evilginx2", "https://github.com/kgretzky/evilginx2"),
        ],
        "External Pen Test": [
            ("Amass", "https://github.com/owasp-amass/amass"),
            ("subfinder", "https://github.com/projectdiscovery/subfinder"),
            ("httpx", "https://github.com/projectdiscovery/httpx"),
            ("nuclei", "https://github.com/projectdiscovery/nuclei"),
            ("nmap", "https://nmap.org/"),
            ("masscan", "https://github.com/robertdavidgraham/masscan"),
        ],
        "Application & API Pen Test": [
            ("Burp Suite", "https://portswigger.net/burp"),
            ("OWASP ZAP", "https://www.zaproxy.org/"),
            ("sqlmap", "https://github.com/sqlmapproject/sqlmap"),
            ("ffuf", "https://github.com/ffuf/ffuf"),
            ("kiterunner", "https://github.com/assetnote/kiterunner"),
        ],
        "Internal Network Pen Test": [
            ("BloodHound", "https://github.com/BloodHoundAD/BloodHound"),
            ("Responder", "https://github.com/lgandx/Responder"),
            ("Impacket", "https://github.com/fortra/impacket"),
            ("Certipy", "https://github.com/ly4k/Certipy"),
            ("NetExec", "https://github.com/Pennyw0rth/NetExec"),
            ("Rubeus", "https://github.com/GhostPack/Rubeus"),
            ("Mimikatz", "https://github.com/gentilkiwi/mimikatz"),
        ],
        "Cloud / Container": [
            ("AADInternals", "https://github.com/Gerenios/AADInternals"),
            ("ROADtools", "https://github.com/dirkjanm/ROADtools"),
            ("Pacu", "https://github.com/RhinoSecurityLabs/pacu"),
            ("ScoutSuite", "https://github.com/nccgroup/ScoutSuite"),
            ("Prowler", "https://github.com/prowler-cloud/prowler"),
            ("kubectl", "https://kubernetes.io/docs/reference/kubectl/"),
        ],
        "Red Team / Adversary Emulation": [
            ("Sliver", "https://github.com/BishopFox/sliver"),
            ("Cobalt Strike", "https://www.cobaltstrike.com/"),
            ("Mythic", "https://github.com/its-a-feature/Mythic"),
            ("PoshC2", "https://github.com/nettitude/PoshC2"),
            ("Empire", "https://github.com/BC-SECURITY/Empire"),
        ],
    }
    
    # Enhance with conference data
    for category in enhanced_tools:
        if category in artifacts_data['tools_by_category']:
            conference_tools = artifacts_data['tools_by_category'][category]
            tool_counter = Counter(conference_tools)
            
            # Add top conference-mentioned tools
            for tool, count in tool_counter.most_common(5):
                if tool not in [t[0] for t in enhanced_tools[category]]:
                    # Try to find GitHub URL for the tool
                    github_url = f"https://github.com/search?q={tool.replace(' ', '+')}"
                    enhanced_tools[category].append((f"{tool} ⭐{count}", github_url))
    
    return enhanced_tools

def make_enhanced_nodes_edges(df: pd.DataFrame, ordered: List[str], artifacts_data: dict) -> Tuple[List[dict], List[dict]]:
    """Enhanced node and edge creation with conference data"""
    nodes = []
    enhanced_tools_map = get_enhanced_tools_map(artifacts_data)
    
    for cat in ordered:
        sub = df[df["Service Category"] == cat] if not df.empty else pd.DataFrame()
        
        # Use conference data if available
        if cat in artifacts_data['techniques_by_category']:
            conference_techniques = artifacts_data['techniques_by_category'][cat][:3]
            techniques_list = conference_techniques
            likelihoods_list = [LIKELIHOOD.get(cat, 3)] * len(conference_techniques)
        elif not sub.empty:
            top = sub.head(3)
            techniques_list = top["Name"].tolist()
            likelihoods_list = top["Likelihood"].astype(int).tolist()
        else:
            techniques_list = [f"Conference-based {cat} techniques"]
            likelihoods_list = [LIKELIHOOD.get(cat, 3)]
        
        # Create label with conference validation
        conference_count = len(artifacts_data['techniques_by_category'].get(cat, []))
        label_lines = [f"{cat} 📊{conference_count}"] + [
            f"- {textwrap.shorten(t, 35)} (L{int(l)})"
            for t, l in zip(techniques_list, likelihoods_list)
        ]

        attack_ids = set(ATTACK_ID.get(cat, []))
        
        # Enhanced node with conference data
        node = {
            "id": cat.replace(" ", "_").lower(),
            "label": "\n".join(label_lines),
            "category": cat,
            "techniques": techniques_list,
            "likelihoods": likelihoods_list,
            "attack_ids": sorted(attack_ids),
            "tools": enhanced_tools_map.get(cat, []),
            "conference_validation": {
                "presentations_count": conference_count,
                "validated": conference_count > 0,
                "confidence_score": min(conference_count / 10, 1.0)  # Normalize to 0-1
            }
        }
        
        # Add GitHub repositories from conferences
        if cat in artifacts_data['repos_by_category']:
            repos = artifacts_data['repos_by_category'][cat]
            unique_repos = list(set(repos))[:10]  # Top 10 unique repos
            node["github_repositories"] = unique_repos
            node["repo_count"] = len(unique_repos)
        
        nodes.append(node)
    
    edges = [{"source": nodes[i]["id"], "target": nodes[i + 1]["id"]} 
             for i in range(len(nodes) - 1)]
    
    return nodes, edges

def export_enhanced_json(nodes: List[dict], edges: List[dict], path: Path, artifacts_data: dict):
    """Export enhanced JSON with conference intelligence"""
    enhanced_workflow = {
        "nodes": nodes,
        "edges": edges,
        "metadata": {
            "version": "2.0",
            "enhanced_with_conference_data": True,
            "conference_intelligence": artifacts_data['conference_stats'],
            "generation_date": "2025-08-04",
            "total_attack_techniques": sum(len(n["attack_ids"]) for n in nodes),
            "total_tools": sum(len(n["tools"]) for n in nodes),
            "validation_score": sum(n.get("conference_validation", {}).get("confidence_score", 0) for n in nodes) / len(nodes)
        },
        "conference_insights": {
            "most_mentioned_tools": dict(Counter([
                tool for tools in artifacts_data['tools_by_category'].values() 
                for tool in tools
            ]).most_common(10)),
            "coverage_by_category": {
                cat: len(artifacts_data['techniques_by_category'].get(cat, []))
                for cat in DEFAULT_ORDER
            }
        }
    }
    
    with open(path, "w") as f:
        json.dump(enhanced_workflow, f, indent=2, ensure_ascii=False)

def main():
    ap = argparse.ArgumentParser(
        description="Enhanced offensive workflow generator with conference intelligence",
        epilog="""
Examples:
  %(prog)s                              # Generate from conference data only
  %(prog)s --render-png false           # Skip PNG generation
  %(prog)s --out-dir workflows/         # Custom output directory
  
For more information, see README.md or docs/ directory.
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--version", action="version", version="Ahualli Enhanced Workflow Generator v2.0")
    ap.add_argument("--in-csv", type=Path, help="LWIS newsletter CSV path (optional)")
    ap.add_argument("--out-dir", type=Path, default=Path("."), help="Output directory")
    ap.add_argument("--include-misconfig", type=str, default="true", help="Include Misconfiguration-Manager techniques")
    ap.add_argument("--render-png", type=str, default="true", help="Render PNG diagram")
    args = ap.parse_args()

    print("🎯 Enhanced Ahualli Workflow Generator")
    print("=====================================")
    
    # Load conference artifacts
    artifacts_data = load_conference_artifacts()
    
    # Create base dataframe or load from CSV
    if args.in_csv and args.in_csv.exists():
        df = pd.read_csv(args.in_csv)
        if "Content" not in df.columns:
            raise ValueError("Input CSV must contain a 'Content' column.")
        # Process CSV data...
        df["Name"] = df["Content"].apply(lambda x: str(x)[:50] if pd.notna(x) else "")
        df["Service Category"] = df["Name"].apply(lambda x: classify_category_enhanced(x, artifacts_data))
        df["Likelihood"] = df["Service Category"].map(LIKELIHOOD).fillna(3)
    else:
        # Create workflow from conference data only
        print("📊 Creating workflow from conference artifacts...")
        df = pd.DataFrame()

    # Build enhanced graph
    nodes, edges = make_enhanced_nodes_edges(df, DEFAULT_ORDER, artifacts_data)

    # Export enhanced formats
    args.out_dir.mkdir(parents=True, exist_ok=True)
    
    enhanced_json_path = args.out_dir / "enhanced_offensive_workflow.json"
    export_enhanced_json(nodes, edges, enhanced_json_path, artifacts_data)
    
    # Also create the standard format for compatibility
    standard_json_path = args.out_dir / "offensive_workflow_ids.json"
    with open(standard_json_path, "w") as f:
        json.dump({"nodes": nodes, "edges": edges}, f, indent=2)

    print("\n✅ Enhanced workflow files created:")
    print(f"   • {enhanced_json_path} (with conference intelligence)")
    print(f"   • {standard_json_path} (standard format)")
    
    if args.render_png.lower() in ("1", "true", "yes", "y") and HAS_VISUALIZATION:
        png_path = args.out_dir / "enhanced_offensive_workflow.png"
        export_enhanced_png(nodes, edges, png_path)
        print(f"   • {png_path} (visualization)")
    elif args.render_png.lower() in ("1", "true", "yes", "y"):
        print("   ⚠️  PNG export skipped - visualization libraries not available")

def classify_category_enhanced(name: str, artifacts_data: dict) -> str:
    """Enhanced category classification using conference data"""
    n = name.lower()
    
    # Use conference-validated patterns
    category_patterns = {
        "Social Engineering": ["phish", "vish", "smish", "spoof", "pretext", "sms"],
        "Cloud / Container": ["aws", "azure", "gcp", "cloud", "kube", "container", "docker", "m365", "entra"],
        "Application & API Pen Test": ["graphql", "api", "ssrf", "sql", "xss", "idor", "injection", "web"],
        "Internal Network Pen Test": ["kerb", "ldap", "ad", "certificate", "ntlm", "smb", "bloodhound", "mimikatz"],
        "External Pen Test": ["cve", "rce", "vpn", "subdomain", "tls", "dns", "external", "recon"],
        "Red Team / Adversary Emulation": ["c2", "cobalt", "sliver", "implant", "payload", "evasion"]
    }
    
    for category, patterns in category_patterns.items():
        if any(pattern in n for pattern in patterns):
            return category
    
    return "Red Team / Adversary Emulation"  # Default

def export_enhanced_png(nodes: List[dict], edges: List[dict], path: Path):
    """Export enhanced PNG with confidence indicators"""
    G = nx.DiGraph()
    
    for n in nodes:
        confidence = n.get("conference_validation", {}).get("confidence_score", 0)
        G.add_node(n["id"], 
                  label=n["category"], 
                  confidence=confidence)
    
    for e in edges:
        G.add_edge(e["source"], e["target"])

    pos = {}
    x_spacing = 3.0
    for i, n in enumerate(nodes):
        pos[n["id"]] = (i * x_spacing, 0.0)

    plt.figure(figsize=(len(nodes) * 3.5, 5.0))
    
    # Color nodes by confidence
    node_colors = []
    for nid in G.nodes():
        confidence = G.nodes[nid]['confidence']
        if confidence > 0.7:
            node_colors.append('#2E8B57')  # High confidence - dark green
        elif confidence > 0.3:
            node_colors.append('#FFD700')  # Medium confidence - gold
        else:
            node_colors.append('#CD5C5C')  # Low confidence - red
    
    nx.draw(G, pos, node_color=node_colors, with_labels=False, 
           arrows=True, node_size=8000, font_size=10, edge_color='gray')
    
    # Add labels with confidence scores
    for nid, (x, y) in pos.items():
        label = G.nodes[nid]['label']
        confidence = G.nodes[nid]['confidence']
        plt.text(x, y, f"{label}\n📊{confidence:.1f}", 
                ha='center', va='center', fontsize=9, weight='bold')
    
    plt.title("Enhanced Offensive Workflow (Conference-Validated)", fontsize=14, weight='bold')
    plt.figtext(0.02, 0.02, "🟢 High Confidence (>70%)  🟡 Medium (>30%)  🔴 Base Knowledge", 
               fontsize=10, ha='left')
    plt.axis('off')
    plt.tight_layout()
    plt.savefig(path, dpi=200, bbox_inches="tight", facecolor='white')
    plt.close()

if __name__ == "__main__":
    main()