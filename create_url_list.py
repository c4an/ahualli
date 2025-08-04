import csv
import re
import time
from urllib.parse import urljoin, urlparse, quote

import pandas as pd
import requests
from bs4 import BeautifulSoup
from tqdm import tqdm

# Selenium imports for browser automation
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, NoSuchElementException
from webdriver_manager.chrome import ChromeDriverManager

# --- CONFIGURATION ---
MAX_CRAWL_DEPTH = 3
HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
}
OUTPUT_CSV = 'pdf_urls.csv'

# --- SEED URLS (Revised and Verified) ---
# Direct links to the presentation archives are more reliable.
DEFCON_SEEDS = [
    "https://media.defcon.org/DEF%20CON%2028/DEF%20CON%2028%20presentations/",
    "https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/",
    "https://media.defcon.org/DEF%20CON%2030/DEF%20CON%2030%20presentations/",
    "https://media.defcon.org/DEF%20CON%2031/DEF%20CON%2031%20presentations/",
    "https://media.defcon.org/DEF%20CON%2032/DEF%20CON%2032%20presentations/",
]

BLACKHAT_SEEDS = [
    # US Events - Try accessible direct media links
    "https://i.blackhat.com/USA-21/Wednesday-Handouts/",
    "https://i.blackhat.com/USA-21/Thursday-Handouts/",
    "https://i.blackhat.com/USA-22/Wednesday-Handouts/",
    "https://i.blackhat.com/USA-22/Thursday-Handouts/",
    # EU Events - Try accessible direct media links  
    "https://i.blackhat.com/EU-21/Wednesday-Briefings/",
    "https://i.blackhat.com/EU-21/Thursday-Briefings/",
]

TROOPERS_SEEDS = [
    "https://troopers.de/downloads/troopers22/",
    "https://troopers.de/downloads/troopers23/",
    "https://troopers.de/downloads/troopers24/",
    # troopers25 is likely not available yet, but we can try
    "https://troopers.de/downloads/troopers25/",
]


# --- METADATA INFERENCE ---
def infer_metadata(url: str) -> tuple[str, int, str, str]:
    """Infers conference, year, event, and filename from a URL."""
    from urllib.parse import unquote
    url_decoded = unquote(url.lower())
    filename = url.split('/')[-1].split('?')[0]

    if "defcon" in url_decoded or "def con" in url_decoded:
        # Match patterns like "DEF CON 31", "DEFCON31", "DC31", etc.
        match = re.search(r'(def\s*con|dc-?|dc)\s*(\d{1,2})', url_decoded)
        if match:
            dc_num = int(match.group(2))
            # Assuming DC28 is 2020
            year = 2020 + (dc_num - 28)
            return "DEF CON", year, f"DC{dc_num}", filename
            
    if "blackhat" in url_decoded or "bh-" in url_decoded or "usa-" in url_decoded or "eu-" in url_decoded:
        # Match patterns like USA-22, BH-US-23, EU-21
        match = re.search(r'(usa|us|eu)-(\d{2})', url_decoded)
        if not match:
             match = re.search(r'bh-(us|eu)-(\d{2})', url_decoded)
        if match:
            year = 2000 + int(match.group(2))
            event = "BHUS" if 'us' in match.group(1) else "BHEU"
            return "Black Hat", year, event, filename

    if "troopers" in url_decoded:
        match = re.search(r'troopers(\d{2})', url_decoded)
        if match:
            year = 2000 + int(match.group(1))
            return "TROOPERS", year, f"TR{match.group(1)}", filename
            
    return "Unknown", 0, "Unknown", filename

# --- CRAWLING LOGIC ---

def fetch_page(url):
    """Fetches page content with error handling."""
    try:
        headers = HEADERS.copy()
        if "i.blackhat.com" in url:
            headers['Referer'] = 'https://www.blackhat.com/'
        
        time.sleep(0.25) # Be polite
        response = requests.get(url, headers=headers, timeout=20)
        if response.status_code == 200:
            return response.content
        else:
            # Only print warnings for client/server errors, not for simple not-founds on optional paths
            if response.status_code >= 400 and response.status_code != 404:
                 print(f"[!] Warning: Status {response.status_code} for {url}")
            return None
    except requests.RequestException as e:
        print(f"[!] Error fetching {url}: {e}")
        return None

def crawl_directory_listing(base_url: str, visited: set) -> list:
    """
    Crawls a simple Apache-style directory listing. This is now the primary method.
    """
    if base_url in visited:
        return []
    visited.add(base_url)
    
    content = fetch_page(base_url)
    if not content:
        return []

    soup = BeautifulSoup(content, 'html.parser')
    links = []
    
    for link in soup.find_all('a', href=True):
        href = link['href']
        
        # Skip parent directory links, mailto, etc.
        if href.startswith('?') or href.startswith('../') or ':' in href:
            continue

        absolute_url = urljoin(base_url, href)
        
        if absolute_url.lower().endswith('.pdf'):
            links.append(absolute_url)
            
    return links

def search_google_dork(query: str, max_results: int = 50) -> list:
    """
    Search Google with dork queries to find PDF URLs.
    Note: This is a basic implementation and may be rate-limited.
    """
    results = []
    
    # Use DuckDuckGo as it's less restrictive than Google
    base_url = "https://duckduckgo.com/html/"
    
    try:
        params = {'q': query}
        time.sleep(1)  # Be respectful
        response = requests.get(base_url, params=params, headers=HEADERS, timeout=10)
        
        if response.status_code != 200:
            print(f"[!] Search failed with status {response.status_code}")
            return results
            
        soup = BeautifulSoup(response.content, 'html.parser')
        
        # Extract URLs from search results
        for link in soup.find_all('a', href=True):
            href = link['href']
            if href.startswith('/l/?uddg='):
                # Extract the actual URL from DuckDuckGo's redirect
                import urllib.parse
                parsed = urllib.parse.parse_qs(href.split('?')[1])
                if 'uddg' in parsed:
                    actual_url = urllib.parse.unquote(parsed['uddg'][0])
                    if (actual_url.lower().endswith('.pdf') and 
                        ('i.blackhat.com' in actual_url or 'troopers.de' in actual_url)):
                        results.append(actual_url)
                        
        return results[:max_results]
        
    except Exception as e:
        print(f"[!] Error in Google dork search: {e}")
        return results

def get_blackhat_urls_via_search() -> list:
    """Get Blackhat PDF URLs using search queries."""
    urls = set()
    
    # Search queries for different years and formats
    queries = [
        'site:i.blackhat.com filetype:pdf "2020"',
        'site:i.blackhat.com filetype:pdf "2021"', 
        'site:i.blackhat.com filetype:pdf "2022"',
        'site:i.blackhat.com filetype:pdf "2023"',
        'site:i.blackhat.com filetype:pdf "2024"',
        'site:i.blackhat.com filetype:pdf "USA-20"',
        'site:i.blackhat.com filetype:pdf "USA-21"',
        'site:i.blackhat.com filetype:pdf "USA-22"',
        'site:i.blackhat.com filetype:pdf "BH-US-23"',
        'site:i.blackhat.com filetype:pdf "BH-US-24"',
        'site:i.blackhat.com filetype:pdf "EU-21"',
        'site:i.blackhat.com filetype:pdf "EU-22"',
    ]
    
    print(f"[*] Searching for Blackhat PDFs via search engines...")
    for query in tqdm(queries, desc="Blackhat searches"):
        search_results = search_google_dork(query)
        urls.update(search_results)
    
    return list(urls)

def get_troopers_urls_via_search() -> list:
    """Get TROOPERS PDF URLs using search queries."""
    urls = set()
    
    # Search queries for TROOPERS
    queries = [
        'site:troopers.de filetype:pdf "TR22"',
        'site:troopers.de filetype:pdf "TR23"',
        'site:troopers.de filetype:pdf "TR24"',
        'site:troopers.de filetype:pdf "TR25"',
        'site:troopers.de filetype:pdf "troopers22"',
        'site:troopers.de filetype:pdf "troopers23"',
        'site:troopers.de filetype:pdf "troopers24"',
        'site:troopers.de filetype:pdf "troopers25"',
    ]
    
    print(f"[*] Searching for TROOPERS PDFs via search engines...")
    for query in tqdm(queries, desc="TROOPERS searches"):
        search_results = search_google_dork(query)
        urls.update(search_results)
    
    return list(urls)

def try_known_troopers_patterns() -> list:
    """Try known TROOPERS URL patterns based on the provided example."""
    urls = set()
    
    # Based on the example: https://troopers.de/downloads/troopers25/TR25_%20Misconfiguration_Manager_3FSJH7.pdf
    # Try some common patterns for 2022-2025
    
    base_patterns = [
        "https://troopers.de/downloads/troopers22/",
        "https://troopers.de/downloads/troopers23/", 
        "https://troopers.de/downloads/troopers24/",
        "https://troopers.de/downloads/troopers25/"
    ]
    
    print("[*] Trying known TROOPERS URL patterns...")
    
    for base_url in base_patterns:
        try:
            # Try to crawl the directory (even though it might be 403)
            content = fetch_page(base_url)
            if content:
                soup = BeautifulSoup(content, 'html.parser')
                for link in soup.find_all('a', href=True):
                    href = link['href']
                    if href.lower().endswith('.pdf'):
                        full_url = urljoin(base_url, href)
                        urls.add(full_url)
        except:
            pass
    
    return list(urls)

def crawl_troopers_agenda_pages() -> list:
    """Crawl TROOPERS agenda pages to find PDF links."""
    urls = set()
    
    agenda_urls = [
        "https://troopers.de/troopers25/agenda/#agenda-day--2025-06-25",
        "https://troopers.de/troopers25/agenda/#agenda-day--2025-06-26"
    ]
    
    print(f"[*] Crawling TROOPERS agenda pages...")
    
    for agenda_url in tqdm(agenda_urls, desc="TROOPERS agenda"):
        try:
            # Remove fragment for actual request
            base_url = agenda_url.split('#')[0]
            
            content = fetch_page(base_url)
            if not content:
                continue
                
            soup = BeautifulSoup(content, 'html.parser')
            
            pdf_count = 0
            download_count = 0
            
            # Look for PDF links in the page
            for link in soup.find_all('a', href=True):
                href = link['href']
                
                # Convert relative URLs to absolute
                if href.startswith('/'):
                    full_url = f"https://troopers.de{href}"
                elif href.startswith('http'):
                    full_url = href
                else:
                    full_url = urljoin(base_url, href)
                
                # Check if it's a PDF link to troopers.de
                if (full_url.lower().endswith('.pdf') and 
                    'troopers.de' in full_url.lower()):
                    urls.add(full_url)
                    pdf_count += 1
                    
            # Since agenda pages may load dynamically, let's try a more direct approach
            # Look for any mentions of known PDF patterns in the page source
            page_text = str(content)
            
            # Extract URLs that might be presentations using regex
            import re
            # Look for URLs ending in .pdf that contain TR25 or troopers25
            pdf_pattern = r'https?://[^\s"\'<>]+\.pdf'
            potential_pdfs = re.findall(pdf_pattern, page_text)
            
            for pdf_url in potential_pdfs:
                if ('troopers.de' in pdf_url.lower() or 
                    'tr25' in pdf_url.lower() or 
                    'troopers25' in pdf_url.lower()):
                    urls.add(pdf_url)
                    pdf_count += 1
            
            # Also try to look for presentation/talk links that might lead to PDFs
            for link in soup.find_all('a', href=True):
                href = link['href']
                link_text = link.get_text().lower()
                
                # Look for links that might be presentations or talks
                if any(keyword in href.lower() or keyword in link_text for keyword in 
                       ['presentation', 'talk', 'slide', 'download', 'material']):
                    download_count += 1
                    if href.startswith('/'):
                        download_url = f"https://troopers.de{href}"
                    elif href.startswith('http'):
                        download_url = href
                    else:
                        download_url = urljoin(base_url, href)
                    
                    # Try to fetch the page to find PDFs
                    try:
                        download_content = fetch_page(download_url)
                        if download_content:
                            download_soup = BeautifulSoup(download_content, 'html.parser')
                            for pdf_link in download_soup.find_all('a', href=True):
                                pdf_href = pdf_link['href']
                                if pdf_href.lower().endswith('.pdf'):
                                    if pdf_href.startswith('/'):
                                        pdf_url = f"https://troopers.de{pdf_href}"
                                    elif pdf_href.startswith('http'):
                                        pdf_url = pdf_href
                                    else:
                                        pdf_url = urljoin(download_url, pdf_href)
                                    
                                    if 'troopers.de' in pdf_url.lower():
                                        urls.add(pdf_url)
                    except:
                        pass  # Skip failed requests
            
            # Removed debug output
                        
        except Exception as e:
            print(f"[!] Error crawling {agenda_url}: {e}")
            continue
    
    return list(urls)

def crawl_blackhat_schedule_pages() -> list:
    """Crawl BlackHat schedule pages to find presentation materials."""
    urls = set()
    
    # BlackHat schedule pages for different years and regions (limited for testing)
    schedule_urls = [
        "https://www.blackhat.com/us-24/briefings/schedule/",
        # "https://www.blackhat.com/us-23/briefings/schedule/",
        # "https://www.blackhat.com/us-22/briefings/schedule/",
        # "https://www.blackhat.com/us-21/briefings/schedule/", 
        # "https://www.blackhat.com/us-20/briefings/schedule/",
        # "https://www.blackhat.com/eu-23/briefings/schedule/",
        # "https://www.blackhat.com/eu-22/briefings/schedule/",
        # "https://www.blackhat.com/eu-21/briefings/schedule/",
        # "https://www.blackhat.com/eu-20/briefings/schedule/",
        # "https://www.blackhat.com/asia-24/briefings/schedule/",
        # "https://www.blackhat.com/asia-23/briefings/schedule/",
        # "https://www.blackhat.com/asia-22/briefings/schedule/", 
        # "https://www.blackhat.com/asia-21/briefings/schedule/",
        # "https://www.blackhat.com/asia-25/briefings/schedule/index.html"
    ]
    
    print(f"[*] Crawling BlackHat schedule pages...")
    
    for schedule_url in tqdm(schedule_urls, desc="BlackHat schedules"):
        try:
            content = fetch_page(schedule_url)
            if not content:
                continue
                
            soup = BeautifulSoup(content, 'html.parser')
            briefing_count = 0
            pdf_count = 0
            
            # Look for briefing/talk links in the schedule
            briefing_links = []
            
            # Look for all links first for debugging
            all_links = soup.find_all('a', href=True)
            print(f"[DEBUG] Total links found: {len(all_links)}")
            
            # Try multiple selectors for briefing links
            for link in soup.find_all('a', href=True):
                href = link['href']
                link_text = link.get_text().strip()
                
                # Print first few links for debugging
                if len(briefing_links) < 3:
                    print(f"[DEBUG] Sample link: {href} | Text: {link_text[:50]}")
                
                # Look for links that might be individual briefings/talks
                # BlackHat URLs often have patterns like /us-24/briefings/[briefing-name].html
                if (href.startswith('/') and 'briefings' in href and 
                    (href.endswith('.html') or '/briefings/' in href) and
                    href != schedule_url.replace('https://www.blackhat.com', '')):
                    
                    # Convert to absolute URL
                    full_url = f"https://www.blackhat.com{href}"
                    briefing_links.append(full_url)
                    
                elif (any(keyword in href.lower() for keyword in 
                         ['briefing', 'talk', 'presentation']) and
                      'blackhat.com' in href):
                    briefing_links.append(href)
            
            # Remove duplicates
            briefing_links = list(set(briefing_links))
            briefing_count = len(briefing_links)
            print(f"[DEBUG] {schedule_url}: Found {briefing_count} potential briefing links")
            
            # Now crawl each briefing page to find presentation materials
            for briefing_url in briefing_links[:10]:  # Limit for testing
                try:
                    time.sleep(0.5)  # Be respectful with timing
                    briefing_content = fetch_page(briefing_url)
                    if not briefing_content:
                        continue
                    
                    briefing_soup = BeautifulSoup(briefing_content, 'html.parser')
                    
                    # Look for "Presentation Materials" or "Materials" links
                    for link in briefing_soup.find_all('a', href=True):
                        href = link['href']
                        link_text = link.get_text().lower()
                        
                        # Check if this is a materials/presentation link
                        if (any(keyword in link_text for keyword in 
                               ['material', 'presentation', 'slide', 'download']) and
                            href.lower().endswith('.pdf')):
                            
                            # Convert to absolute URL
                            if href.startswith('/'):
                                pdf_url = f"https://www.blackhat.com{href}"
                            elif href.startswith('http'):
                                pdf_url = href  
                            else:
                                pdf_url = urljoin(briefing_url, href)
                            
                            # Check if it's a BlackHat PDF (i.blackhat.com domain)
                            if 'blackhat.com' in pdf_url.lower():
                                urls.add(pdf_url)
                                pdf_count += 1
                                
                except Exception as e:
                    continue  # Skip failed briefing pages
            
            if briefing_count > 0:
                print(f"[*] {schedule_url}: Found {briefing_count} briefings, {pdf_count} PDFs")
                        
        except Exception as e:
            print(f"[!] Error crawling {schedule_url}: {e}")
            continue
    
    return list(urls)

def setup_selenium_driver():
    """Setup headless Chrome driver for Selenium."""
    chrome_options = Options()
    chrome_options.add_argument("--headless")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument("--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
    
    # Install and setup ChromeDriver automatically
    driver = webdriver.Chrome(
        service=webdriver.chrome.service.Service(ChromeDriverManager().install()),
        options=chrome_options
    )
    
    return driver

def crawl_blackhat_with_selenium() -> list:
    """Crawl BlackHat schedule pages using Selenium to handle JavaScript."""
    urls = set()
    
    # BlackHat schedule pages for different years and regions (limited for testing)
    schedule_urls = [
        "https://www.blackhat.com/us-24/briefings/schedule/",
        # "https://www.blackhat.com/us-23/briefings/schedule/",
        # "https://www.blackhat.com/us-22/briefings/schedule/",
        # "https://www.blackhat.com/us-21/briefings/schedule/", 
        # "https://www.blackhat.com/eu-23/briefings/schedule/",
        # "https://www.blackhat.com/eu-22/briefings/schedule/",
        # Add more as needed
    ]
    
    print(f"[*] Starting BlackHat crawling with Selenium...")
    driver = None
    
    try:
        driver = setup_selenium_driver()
        
        for schedule_url in tqdm(schedule_urls, desc="BlackHat Selenium"):
            try:
                print(f"[*] Loading {schedule_url}")
                driver.get(schedule_url)
                
                # Wait for content to load
                WebDriverWait(driver, 10).until(
                    EC.presence_of_element_located((By.TAG_NAME, "body"))
                )
                
                # Give extra time for JavaScript to populate content
                time.sleep(3)
                
                # Look for briefing links - try multiple selectors
                briefing_links = []
                
                # Search directly for PDF links on the schedule page itself
                # BlackHat sometimes has direct PDF links in the schedule
                pdf_links = driver.find_elements(By.CSS_SELECTOR, "a[href$='.pdf']")
                direct_pdf_count = 0
                
                for link in pdf_links:
                    try:
                        href = link.get_attribute('href')
                        if href and ('blackhat.com' in href or 'i.blackhat.com' in href):
                            urls.add(href)
                            direct_pdf_count += 1
                            print(f"[+] Found direct PDF: {href}")
                    except:
                        continue
                
                print(f"[*] Found {direct_pdf_count} direct PDFs on schedule page")
                
                # Also try to navigate to the main briefings page
                main_pdf_count = 0
                try:
                    briefings_main_url = f"https://www.blackhat.com/{schedule_url.split('/')[3]}/briefings.html"
                    print(f"[DEBUG] Trying briefings main page: {briefings_main_url}")
                    
                    driver.get(briefings_main_url)
                    time.sleep(3)
                    
                    # Look for PDF links on the main briefings page
                    main_pdf_links = driver.find_elements(By.CSS_SELECTOR, "a[href$='.pdf']")
                    
                    for link in main_pdf_links:
                        try:
                            href = link.get_attribute('href')
                            if href and ('blackhat.com' in href or 'i.blackhat.com' in href):
                                urls.add(href)
                                main_pdf_count += 1
                                print(f"[+] Found PDF on main page: {href}")
                        except:
                            continue
                    
                    print(f"[*] Found {main_pdf_count} PDFs on main briefings page")
                    
                except:
                    pass
                
                # Simplified briefing link detection - just look for any links with briefing titles
                try:
                    all_links = driver.find_elements(By.TAG_NAME, "a")
                    for element in all_links:
                        try:
                            href = element.get_attribute('href')
                            if (href and 'blackhat.com' in href and '/briefings/' in href and
                                href.endswith('.html') and 'schedule' not in href):
                                briefing_links.append(href)
                        except:
                            continue
                            
                    # Remove duplicates
                    briefing_links = list(set(briefing_links))
                except:
                    pass
                
                print(f"[*] Found {len(briefing_links)} potential briefing links")
                
                # Skip individual briefing pages for now since we're finding PDFs directly
                # This section can be re-enabled if needed
                pdf_count = direct_pdf_count + main_pdf_count
                
                print(f"[*] {schedule_url}: Found {pdf_count} PDFs total")
                        
            except Exception as e:
                print(f"[!] Error crawling {schedule_url}: {e}")
                continue
                
    except Exception as e:
        print(f"[!] Selenium setup failed: {e}")
        
    finally:
        if driver:
            driver.quit()
    
    return list(urls)

def main():
    """Main function to orchestrate the crawling process."""
    print("--- Starting Improved Conference PDF Crawler ---")
    
    all_found_urls = set()
    visited_sites = set()
    all_seeds = DEFCON_SEEDS + BLACKHAT_SEEDS + TROOPERS_SEEDS

    print(f"Crawling {len(all_seeds)} seed URLs...")
    for seed in tqdm(all_seeds, desc="Crawling Seeds"):
        urls = crawl_directory_listing(seed, visited_sites)
        all_found_urls.update(urls)
    
    # Try known TROOPERS patterns first
    try:
        troopers_pattern_urls = try_known_troopers_patterns()
        all_found_urls.update(troopers_pattern_urls)
        print(f"[+] Found {len(troopers_pattern_urls)} TROOPERS URLs from known patterns")
    except Exception as e:
        print(f"[!] TROOPERS pattern matching failed: {e}")
    
    # Try TROOPERS agenda page crawling
    try:
        troopers_agenda_urls = crawl_troopers_agenda_pages()
        all_found_urls.update(troopers_agenda_urls)
        print(f"[+] Found {len(troopers_agenda_urls)} TROOPERS URLs from agenda")
    except Exception as e:
        print(f"[!] TROOPERS agenda crawl failed: {e}")
    
    # Try BlackHat schedule page crawling with Selenium
    try:
        blackhat_selenium_urls = crawl_blackhat_with_selenium()
        all_found_urls.update(blackhat_selenium_urls)
        print(f"[+] Found {len(blackhat_selenium_urls)} BlackHat URLs from Selenium crawl")
    except Exception as e:
        print(f"[!] BlackHat Selenium crawl failed: {e}")
    
    # Try search-based discovery for Blackhat and TROOPERS (commented out for now)
    # Search engines may block automated requests or return limited results
    # try:
    #     blackhat_urls = get_blackhat_urls_via_search()
    #     all_found_urls.update(blackhat_urls)
    #     print(f"[+] Found {len(blackhat_urls)} Blackhat URLs via search")
    # except Exception as e:
    #     print(f"[!] Blackhat search failed: {e}")
    
    # try:
    #     troopers_urls = get_troopers_urls_via_search()
    #     all_found_urls.update(troopers_urls)
    #     print(f"[+] Found {len(troopers_urls)} TROOPERS URLs via search")
    # except Exception as e:
    #     print(f"[!] TROOPERS search failed: {e}")

    # --- Process and Filter Results ---
    if not all_found_urls:
        print("\n[!] No PDFs were found. Check seed URLs and network connection.")
        return

    print(f"\n[+] Found {len(all_found_urls)} raw URLs. Processing and filtering...")
    
    processed_data = []
    for url in all_found_urls:
        conference, year, event, filename = infer_metadata(url)
        
        # Apply the date range filters from the original prompt
        if conference == "DEF CON" and not (2020 <= year <= 2024):
            continue
        if conference == "Black Hat" and not (2020 <= year <= 2024):
            continue
        if conference == "TROOPERS" and not (2022 <= year <= 2025):
            continue
        if conference == "Unknown":
            continue
            
        processed_data.append({
            'url': url, 'conference': conference, 'year': year,
            'event': event, 'filename': filename
        })

    # --- Write to CSV (with a safety check) ---
    if not processed_data:
        print("\n[!] After filtering, no valid PDFs were found for the specified years. No CSV file will be created.")
        return
        
    df = pd.DataFrame(processed_data)
    df.drop_duplicates(subset=['url'], inplace=True)
    df.sort_values(by=['conference', 'year', 'url'], inplace=True)

    df.to_csv(OUTPUT_CSV, index=False, quoting=csv.QUOTE_ALL)

    print("\n--- Crawling Complete ---")
    print(f"[*] Wrote {len(df)} unique and filtered PDF URLs to '{OUTPUT_CSV}'.")
    print("You can now use this file as input for the artifact generation script.")

if __name__ == "__main__":
    main()
