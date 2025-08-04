import feedparser
import requests
from bs4 import BeautifulSoup
import pandas as pd
import re
from datetime import datetime

def extract_tools_techniques(text):
    tools = set()
    techniques = set()

    for line in text.splitlines():
        line = line.strip()
        if any(keyword in line.lower() for keyword in ['tool', 'released', 'project', 'utility']):
            tools.add(line)
        if any(keyword in line.lower() for keyword in ['exploit', 'technique', 'bypass', 'privilege escalation', 'lateral movement', 'cve']):
            techniques.add(line)

    return sorted(tools), sorted(techniques)


def get_links():
    # Load the RSS/Atom feed
    feed_url = "https://blog.badsectorlabs.com/feeds/all.atom.xml"
    feed = feedparser.parse(feed_url)

    # Filter only LWiS newsletter links
    newsletter_links = [
        entry.link for entry in feed.entries
        if "last-week-in-security-lwis" in entry.link
    ]
    
    # Print all links
    for link in newsletter_links:
        print(link)
    return newsletter_links

def fetch_newsletter_text(url):
    try:
        res = requests.get(url)
        res.raise_for_status()
        soup = BeautifulSoup(res.text, "html.parser")

        # Look for <article> or <main> which wraps blog content
        article = soup.find("article")
        if not article:
            article = soup.find("main")

        if not article:
            print(f"⚠️ Could not find article/main content in {url}")
            return ""

        # Get all paragraphs and list items
        parts = article.find_all(['p', 'li', 'h2', 'h3', 'pre'])
        text = "\n".join(part.get_text(separator=" ").strip() for part in parts if part.get_text(strip=True))
        return text

    except Exception as e:
        print(f"❌ Error fetching {url}: {e}")
        return ""

def extract_date_from_url(url):
    match = re.search(r"(\d{4}-\d{2}-\d{2})", url)
    if match:
        return datetime.strptime(match.group(1), "%Y-%m-%d")
    return None

def extract_tools_techniques(text):
    tools = set()
    techniques = set()
    for line in text.splitlines():
        line = line.strip()
        lower_line = line.lower()
        if any(k in lower_line for k in ["tool", "released", "github", "script", "framework"]):
            tools.add(line)
        if any(k in lower_line for k in ["exploit", "technique", "cve-", "bypass", "lpe", "privilege escalation", "persistence", "payload"]):
            techniques.add(line)
    return sorted(tools), sorted(techniques)



def main():
    # Aggregate all content
    # Collect everything with date tags
    entries = []
    combined_text = ""
    newsletter_links = get_links()
    for url in newsletter_links:
        print(f"🔄 Processing: {url}")
        date = extract_date_from_url(url)
        if not date:
            print(f"⚠️ Skipping URL (no date found): {url}")
            continue

        content = fetch_newsletter_text(url)
        if not content.strip():
            continue

        tools, techniques = extract_tools_techniques(content)

        for tool in tools:
            entries.append({"Date": date, "Type": "Tool", "Content": tool})
        for tech in techniques:
            entries.append({"Date": date, "Type": "Technique", "Content": tech})

    # Convert to DataFrame and sort
    df = pd.DataFrame(entries)
    df.sort_values(by="Date", ascending=False, inplace=True)

    # Optional: Save or show
    df.to_csv("lwisd_summary_by_date.csv", index=False)
    print("✅ Done! Saved to lwisd_summary_by_date.csv")


if __name__ == "__main__":
    main()
