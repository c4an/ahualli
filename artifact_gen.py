import csv
import json
import os
import re
import time
import io
import hashlib
import pickle
import logging
from collections import defaultdict
from urllib.parse import urlparse, urlunparse
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional

import pandas as pd
import requests
from tqdm import tqdm

# PyMuPDF is required: pip install PyMuPDF
try:
    import fitz  # PyMuPDF
except ImportError:
    print("PyMuPDF not found. Please install it: pip install PyMuPDF")
    exit()

# --- CONFIGURATION ---
@dataclass
class Config:
    # File paths
    pdf_urls_file: str = 'pdf_urls.csv'
    artifacts_dir: str = 'artifacts'
    cache_dir: str = 'cache'
    
    # Processing settings
    max_workers: int = 4
    request_timeout: int = 30
    max_retries: int = 3
    max_pdf_size_mb: int = 50
    
    # Analysis settings
    min_text_length: int = 100
    
    # Topics
    priority_topics: List[str] = None
    
    def __post_init__(self):
        if self.priority_topics is None:
            self.priority_topics = [
                "appsec", "aws", "azure_entra", "m365", "sharepoint",
                "microsoft_onprem", "network_exploitation", "red_teaming"
            ]

# Global config instance
config = Config()

# Setup structured logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('artifact_gen.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# --- CACHING SYSTEM ---

class PDFCache:
    def __init__(self, cache_dir: str = "cache"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        logger.info(f"Cache directory: {self.cache_dir.absolute()}")
    
    def get_cache_key(self, pdf_url: str) -> str:
        """Generate cache key from PDF URL"""
        return hashlib.md5(pdf_url.encode()).hexdigest()
    
    def is_cached(self, pdf_url: str) -> bool:
        """Check if PDF analysis is cached"""
        cache_file = self.cache_dir / f"{self.get_cache_key(pdf_url)}.pkl"
        return cache_file.exists()
    
    def save(self, pdf_url: str, data: dict):
        """Save PDF analysis to cache"""
        cache_file = self.cache_dir / f"{self.get_cache_key(pdf_url)}.pkl"
        try:
            with open(cache_file, 'wb') as f:
                pickle.dump(data, f)
            logger.debug(f"Cached analysis for {pdf_url[:50]}...")
        except Exception as e:
            logger.warning(f"Failed to cache {pdf_url}: {e}")
    
    def load(self, pdf_url: str) -> dict:
        """Load PDF analysis from cache"""
        cache_file = self.cache_dir / f"{self.get_cache_key(pdf_url)}.pkl"
        try:
            with open(cache_file, 'rb') as f:
                data = pickle.load(f)
                logger.debug(f"Loaded cached analysis for {pdf_url[:50]}...")
                return data
        except Exception as e:
            logger.warning(f"Failed to load cache for {pdf_url}: {e}")
            return {}
    
    def clear_cache(self):
        """Clear all cached data"""
        for cache_file in self.cache_dir.glob("*.pkl"):
            cache_file.unlink()
        logger.info("Cache cleared")

# Global cache instance
pdf_cache = PDFCache(config.cache_dir)

# --- PDF PARSING & ANALYSIS (ENHANCED) ---

def download_and_parse_pdf(pdf_url: str, max_retries: int = None) -> Tuple[str, int, list, dict]:
    """
    Downloads a PDF from a URL into memory, extracts its text, page count,
    all embedded hyperlink annotations, and metadata with enhanced error handling.
    """
    if max_retries is None:
        max_retries = config.max_retries
    
    # Properly encode URL to handle spaces and special characters
    # Only encode if URL contains unencoded spaces (avoid double-encoding)
    from urllib.parse import urlparse, urlunparse, quote
    if ' ' in pdf_url:
        parsed = urlparse(pdf_url)
        encoded_path = quote(parsed.path, safe='/')
        encoded_url = urlunparse((parsed.scheme, parsed.netloc, encoded_path, parsed.params, parsed.query, parsed.fragment))
    else:
        encoded_url = pdf_url
    
    # Check cache first (use original URL as cache key for consistency)
    if pdf_cache.is_cached(pdf_url):
        cached_data = pdf_cache.load(pdf_url)
        if cached_data:
            logger.debug(f"Using cached data for {pdf_url[:50]}...")
            return (
                cached_data.get('text', ''),
                cached_data.get('pages', 0),
                cached_data.get('hyperlinks', []),
                cached_data.get('metadata', {})
            )
    
    for attempt in range(max_retries):
        try:
            logger.debug(f"Attempting to download {encoded_url} (attempt {attempt + 1}/{max_retries})")
            
            # Download with size check
            response = requests.get(encoded_url, timeout=config.request_timeout, stream=True)
            response.raise_for_status()
            
            # Check content length
            content_length = response.headers.get('content-length')
            if content_length:
                size_mb = int(content_length) / (1024 * 1024)
                if size_mb > config.max_pdf_size_mb:
                    logger.warning(f"PDF too large ({size_mb:.1f}MB): {pdf_url}")
                    metadata = {"status": "too_large", "size_mb": size_mb}
                    return "", 0, [], metadata

            # Read PDF content into memory
            pdf_bytes = response.content
            actual_size_mb = len(pdf_bytes) / (1024 * 1024)
            
            pdf_document = fitz.open(stream=pdf_bytes, filetype="pdf")
            
            # Extract metadata
            metadata = extract_pdf_metadata(pdf_document, actual_size_mb)
            
            full_text = ""
            hyperlinks = []
            page_count = len(pdf_document)
            
            for page_num in range(page_count):
                page = pdf_document.load_page(page_num)
                page_text = page.get_text()
                full_text += page_text + "\n"
                
                # Extract embedded hyperlinks
                for link in page.get_links():
                    if "uri" in link:
                        hyperlinks.append(link["uri"])
            
            pdf_document.close()
            
            # Validate extracted text
            if len(full_text.strip()) < config.min_text_length:
                logger.warning(f"Very little text extracted from {pdf_url}")
                metadata["status"] = "low_text_content"
            else:
                metadata["status"] = "success"
            
            # Cache successful results
            cache_data = {
                'text': full_text,
                'pages': page_count,
                'hyperlinks': hyperlinks,
                'metadata': metadata
            }
            pdf_cache.save(pdf_url, cache_data)
            
            logger.info(f"Successfully processed PDF: {metadata.get('title', 'Unknown')} ({actual_size_mb:.1f}MB, {page_count} pages)")
            return full_text, page_count, hyperlinks, metadata

        except requests.exceptions.Timeout as e:
            logger.warning(f"Timeout downloading {pdf_url} (attempt {attempt + 1}): {e}")
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)  # Exponential backoff
                continue
            metadata = {"status": "timeout", "error": str(e), "attempts": attempt + 1}
            
        except requests.exceptions.RequestException as e:
            logger.warning(f"Request failed for {pdf_url} (attempt {attempt + 1}): {e}")
            if attempt < max_retries - 1:
                time.sleep(2 ** attempt)
                continue
            metadata = {"status": "request_error", "error": str(e), "attempts": attempt + 1}
            
        except Exception as e:
            logger.error(f"Parsing failed for {pdf_url} (attempt {attempt + 1}): {e}")
            if attempt < max_retries - 1:
                time.sleep(1)
                continue
            metadata = {"status": "parse_error", "error": str(e), "attempts": attempt + 1}
        
    return "", 0, [], metadata

def extract_pdf_metadata(pdf_document, file_size_mb: float) -> dict:
    """Extract comprehensive PDF metadata"""
    try:
        metadata = pdf_document.metadata or {}
        
        return {
            "title": metadata.get("title", "").strip(),
            "author": metadata.get("author", "").strip(),
            "subject": metadata.get("subject", "").strip(),
            "creator": metadata.get("creator", "").strip(),
            "producer": metadata.get("producer", "").strip(),
            "creation_date": metadata.get("creationDate", ""),
            "modification_date": metadata.get("modDate", ""),
            "page_count": len(pdf_document),
            "has_toc": bool(pdf_document.get_toc()),
            "is_encrypted": pdf_document.needs_pass,
            "file_size_mb": file_size_mb,
            "status": "success"
        }
    except Exception as e:
        logger.warning(f"Failed to extract PDF metadata: {e}")
        return {
            "page_count": len(pdf_document),
            "file_size_mb": file_size_mb,
            "status": "metadata_error",
            "error": str(e)
        }

def summarize_and_tag_text(text: str, pdf_metadata: dict = None) -> dict:
    """
    Performs keyword-based analysis on the extracted PDF text to generate a summary.
    This simulates a more advanced NLP/LLM analysis pipeline.
    """
    summary = {
        "topics": [], "clouds": [], "platforms": [], "tools": [],
        "mitre_attack": [], "poc_status": "concept",
        "key_findings": [], "defensive_takeaways": [],
        "pdf_metadata": pdf_metadata or {}
    }
    text_lower = text.lower()

    # Topic and Cloud/Platform Tagging
    topic_map = {
        "azure_entra": (["azure", "entra id", "entraid", "aadinternals"], ["Azure", "M365"]),
        "aws": (["aws", "amazon web services", "s3", "ec2", "lambda", "iam"], ["AWS"]),
        "microsoft_onprem": (["active directory", "adcs", "sccm", "intune", "defender for identity"], ["Windows"]),
        "appsec": (["ssrf", "xss", "cross-site", "deserialization", "oauth", "saml"], []),
        "network_exploitation": (["llmnr", "net-ntlm", "responder", "kerberoasting"], []),
        "red_teaming": (["red team", "c2", "cobalt strike", "evasion"], [])
    }

    for topic, (keywords, assets) in topic_map.items():
        if any(kw in text_lower for kw in keywords):
            summary["topics"].append(topic)
            summary["clouds"].extend(assets)
    
    # Tool Identification
    tool_map = {
        "BloodHound": "bloodhound", "Certipy": "certipy", "AADInternals": "aadinternals",
        "ROADtools": "roadtools", "Pacu": "pacu", "Responder": "responder",
        "Cobalt Strike": "cobalt strike", "Metasploit": "metasploit", "Burp Suite": "burp suite"
    }
    for tool_name, tool_kw in tool_map.items():
        if tool_kw in text_lower:
            summary["tools"].append(tool_name)

    # Simple summary generation (can be replaced with LLM calls)
    if "azure_entra" in summary["topics"]:
        summary["key_findings"].append("Identified potential misconfigurations in Azure AD / Entra ID.")
        summary["defensive_takeaways"].append("Audit Entra ID application registrations and conditional access policies.")
    if "aws" in summary["topics"]:
        summary["key_findings"].append("Techniques for IAM privilege escalation were discussed.")
        summary["defensive_takeaways"].append("Enforce least privilege on IAM roles and monitor CloudTrail for suspicious API calls.")
    if "microsoft_onprem" in summary["topics"]:
        summary["key_findings"].append("ADCS (ESC8) or Kerberos delegation abuse vectors are present.")
        summary["defensive_takeaways"].append("Monitor for certificate-based authentication anomalies and harden Kerberos delegation settings.")
    
    if "proof of concept" in text_lower or "poc" in text_lower:
        summary["poc_status"] = "public_poc"
        
    # Remove duplicates
    for key in summary:
        if isinstance(summary[key], list):
            summary[key] = sorted(list(set(summary[key])))
            
    summary["confidence"] = 0.85 # Confidence score for this heuristic-based method
    return summary


# --- CORE LOGIC (UNCHANGED, BUT NOW USES REAL FUNCTIONS) ---

def normalize_url(url: str) -> str:
    """Normalizes a URL."""
    try:
        parts = urlparse(url.strip().rstrip('/'))
        query = '&'.join(p for p in parts.query.split('&') if not p.startswith('utm_'))
        return urlunparse((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.params, query, '')).lower()
    except:
        return url.strip().lower()

def classify_reference(url: str) -> tuple[str, str]:
    """Classifies a URL into a category and extracts its domain."""
    try:
        domain = urlparse(url).netloc
        if 'github.com' in domain:
            path_parts = urlparse(url).path.strip('/').split('/')
            if len(path_parts) >= 2 and '.' not in path_parts[-1] and path_parts[-1] not in ['issues', 'pulls', 'blob', 'tree']:
                return 'github_repo', domain
            else:
                return 'github_file', domain
        if any(b in domain for b in ['blogspot.com', 'medium.com', 'specterops.io', 'trustedsec.com', 'posts.']):
            return 'blog', domain
        if any(d in domain for d in ['microsoft.com', 'aws.amazon.com', 'docs.', 'arxiv.org', 'rfc-editor.org']):
            return 'doc/spec', domain
        return 'other', domain
    except:
        return 'other', 'unknown'

def process_single_pdf(doc_info: dict) -> Tuple[Optional[dict], List[dict]]:
    """Process a single PDF and return summary and references"""
    pdf_url = doc_info['url']
    
    try:
        # 1. Download and Parse PDF
        text, pages, hyperlinks, pdf_metadata = download_and_parse_pdf(pdf_url)
        if not text:
            logger.warning(f"No text extracted from {pdf_url}")
            return None, []
            
        # 2. Extract and Normalize References
        found_urls = set(hyperlinks)
        # Regex to find URLs in the body text
        text_urls = re.findall(r'https?://[^\s"\'<>`]+', text)
        found_urls.update(text_urls)

        doc_references = []
        for ref_url in found_urls:
            normalized_ref = normalize_url(ref_url)
            ref_type, domain = classify_reference(normalized_ref)
            
            repo_owner, repo_name = (None, None)
            if ref_type == 'github_repo':
                path_parts = urlparse(normalized_ref).path.strip('/').split('/')
                if len(path_parts) >= 2:
                    repo_owner, repo_name = path_parts[0], path_parts[1]

            doc_references.append({
                "pdf_url": pdf_url, "ref_url": normalized_ref, "ref_type": ref_type,
                "domain": domain, "repo_owner": repo_owner, "repo_name": repo_name
            })

        # 3. Summarize and Tag
        summary_data = summarize_and_tag_text(text, pdf_metadata)
        
        # 4. Combine data for final summary
        final_summary = {
            "pdf_url": pdf_url, 
            "conference": doc_info['conference'], 
            "year": doc_info['year'],
            "title_from_filename": doc_info['filename'].replace('.pdf', ''), 
            "authors": [],
            "pages": pages, 
            **summary_data,
            "external_repos": sorted([ref['ref_url'] for ref in doc_references if ref['ref_type'] == 'github_repo']),
            "external_blogs": sorted([ref['ref_url'] for ref in doc_references if ref['ref_type'] == 'blog']),
        }
        
        return final_summary, doc_references
        
    except Exception as e:
        logger.error(f"Failed to process {pdf_url}: {e}")
        return None, []

def process_pipeline_parallel(pdf_list: list):
    """Main processing pipeline with parallel processing."""
    all_summaries = []
    all_references = []
    
    logger.info(f"Processing {len(pdf_list)} PDFs with {config.max_workers} workers...")
    
    # Process PDFs in parallel
    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        # Submit all tasks
        future_to_pdf = {executor.submit(process_single_pdf, doc_info): doc_info for doc_info in pdf_list}
        
        # Process completed tasks with progress bar
        for future in tqdm(as_completed(future_to_pdf), total=len(pdf_list), desc="Analyzing PDFs"):
            doc_info = future_to_pdf[future]
            try:
                summary, references = future.result()
                if summary:
                    all_summaries.append(summary)
                    all_references.extend(references)
                    logger.debug(f"Completed: {doc_info['filename']}")
            except Exception as e:
                logger.error(f"Error processing {doc_info['url']}: {e}")
    
    logger.info(f"Processed {len(all_summaries)} PDFs successfully")
    return all_summaries, all_references

def process_pipeline(pdf_list: list):
    """Main processing pipeline - uses parallel processing by default."""
    return process_pipeline_parallel(pdf_list)

def write_artifacts(summaries: list, references: list):
    """Writes all the processed data to the final artifact files."""
    artifacts_dir = Path(config.artifacts_dir)
    artifacts_dir.mkdir(exist_ok=True)

    logger.info(f"Writing artifacts to {artifacts_dir.absolute()}")

    # 1. summary.jsonl
    summary_path = artifacts_dir / 'summary.jsonl'
    with open(summary_path, 'w', encoding='utf-8') as f:
        for summary in summaries:
            f.write(json.dumps(summary, ensure_ascii=False) + '\n')
    logger.info(f"Wrote {len(summaries)} records to {summary_path}")

    # 2. topic_index.csv
    topic_path = artifacts_dir / 'topic_index.csv'
    topic_data = []
    for summary in summaries:
        row = {'pdf_url': summary['pdf_url']}
        for topic in config.priority_topics:
            row[topic] = topic in summary.get('topics', [])
        topic_data.append(row)
    if topic_data:
        pd.DataFrame(topic_data).to_csv(topic_path, index=False)
        logger.info(f"Wrote topic index to {topic_path}")

    # 2.1. processing_stats.json - New artifact with processing statistics
    stats = {
        "total_pdfs_processed": len(summaries),
        "successful_extractions": len([s for s in summaries if s.get('pdf_metadata', {}).get('status') == 'success']),
        "failed_extractions": len([s for s in summaries if s.get('pdf_metadata', {}).get('status') != 'success']),
        "total_references_found": len(references),
        "unique_domains": len(set(ref['domain'] for ref in references)),
        "github_repos_found": len([ref for ref in references if ref['ref_type'] == 'github_repo']),
        "total_pages_analyzed": sum(s.get('pages', 0) for s in summaries),
        "avg_pages_per_pdf": sum(s.get('pages', 0) for s in summaries) / len(summaries) if summaries else 0,
        "topics_distribution": {topic: sum(1 for s in summaries if topic in s.get('topics', [])) for topic in config.priority_topics}
    }
    stats_path = artifacts_dir / 'processing_stats.json'
    with open(stats_path, 'w', encoding='utf-8') as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)
    logger.info(f"Wrote processing statistics to {stats_path}")

    # 3. refs.csv and refs_dedup.csv
    if references:
        refs_df = pd.DataFrame(references).drop_duplicates()
        refs_path = artifacts_dir / 'refs.csv'
        refs_df.to_csv(refs_path, index=False)
        logger.info(f"Wrote {len(refs_df)} references to {refs_path}")

        refs_dedup = refs_df.groupby('ref_url').agg(
            appearances=('pdf_url', 'count'),
            first_seen_pdf_url=('pdf_url', 'first')
        ).reset_index()
        refs_dedup = refs_dedup.merge(refs_df[['ref_url', 'ref_type', 'domain']].drop_duplicates('ref_url'), on='ref_url', how='left')
        dedup_path = artifacts_dir / 'refs_dedup.csv'
        refs_dedup.to_csv(dedup_path, index=False)
        logger.info(f"Wrote {len(refs_dedup)} deduplicated references to {dedup_path}")
        
        # 4. repos.csv (Placeholder enrichment)
        github_repos = refs_df[refs_df['ref_type'] == 'github_repo']['ref_url'].unique()
        if len(github_repos) > 0:
            enriched_repos = []
            for repo_url in tqdm(github_repos, desc="Enriching Repos (Simulated)"):
                enriched_repos.append({
                    "repo_url": repo_url, "description": "Placeholder description.",
                    "stars": "N/A", "last_commit_date": "N/A",
                    "first_seen_pdf_url": refs_dedup[refs_dedup['ref_url'] == repo_url]['first_seen_pdf_url'].iloc[0],
                    "appearances": refs_dedup[refs_dedup['ref_url'] == repo_url]['appearances'].iloc[0]
                })
            repos_path = artifacts_dir / 'repos.csv'
            pd.DataFrame(enriched_repos).to_csv(repos_path, index=False)
            logger.info(f"Wrote {len(enriched_repos)} repos to {repos_path}")

    logger.info("Artifact generation completed successfully")


def main():
    """Main function to run the entire pipeline with enhanced features."""
    logger.info("=== Starting Enhanced Artifact Generation Pipeline ===")
    
    try:
        with open(config.pdf_urls_file, 'r', encoding='utf-8') as f:
            pdf_list = list(csv.DictReader(f))
            # Uncomment for testing: pdf_list = pdf_list[:15]
    except FileNotFoundError:
        logger.error(f"Input file not found: '{config.pdf_urls_file}'. Please run create_url_list.py first.")
        return
    except Exception as e:
        logger.error(f"Error reading PDF URLs file: {e}")
        return

    if not pdf_list:
        logger.error("The PDF URL file is empty. Nothing to process.")
        return

    logger.info(f"Loaded {len(pdf_list)} PDFs to process")
    
    # Check if cache exists and offer to clear it
    cache_files = list(Path(config.cache_dir).glob("*.pkl"))
    if cache_files:
        logger.info(f"Found {len(cache_files)} cached analyses")
    
    # Process PDFs
    start_time = time.time()
    summaries, references = process_pipeline(pdf_list)
    processing_time = time.time() - start_time
    
    if summaries:
        logger.info(f"Successfully processed {len(summaries)}/{len(pdf_list)} PDFs in {processing_time:.1f}s")
        write_artifacts(summaries, references)
        
        # Print summary stats
        logger.info("=== Processing Summary ===")
        logger.info(f"Total PDFs: {len(pdf_list)}")
        logger.info(f"Successful: {len(summaries)}")
        logger.info(f"Failed: {len(pdf_list) - len(summaries)}")
        logger.info(f"References found: {len(references)}")
        logger.info(f"Processing time: {processing_time:.1f}s")
        logger.info(f"Artifacts saved to: {Path(config.artifacts_dir).absolute()}")
        
    else:
        logger.error("No summaries were generated. Check logs for errors.")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Enhanced PDF Intelligence Extraction Pipeline")
    parser.add_argument("--pdf-urls", default=config.pdf_urls_file, 
                       help="Path to PDF URLs CSV file")
    parser.add_argument("--output-dir", default=config.artifacts_dir,
                       help="Output directory for artifacts")
    parser.add_argument("--cache-dir", default=config.cache_dir,
                       help="Cache directory for processed PDFs")
    parser.add_argument("--workers", type=int, default=config.max_workers,
                       help="Number of parallel workers")
    parser.add_argument("--timeout", type=int, default=config.request_timeout,
                       help="Request timeout in seconds")
    parser.add_argument("--max-size", type=int, default=config.max_pdf_size_mb,
                       help="Maximum PDF size in MB")
    parser.add_argument("--clear-cache", action="store_true",
                       help="Clear cache before processing")
    parser.add_argument("--test-run", type=int, metavar="N",
                       help="Process only first N PDFs for testing")
    parser.add_argument("--verbose", "-v", action="store_true",
                       help="Enable verbose logging")
    
    args = parser.parse_args()
    
    # Update config with command line arguments
    config.pdf_urls_file = args.pdf_urls
    config.artifacts_dir = args.output_dir
    config.cache_dir = args.cache_dir
    config.max_workers = args.workers
    config.request_timeout = args.timeout
    config.max_pdf_size_mb = args.max_size
    
    # Reinitialize cache with new directory
    pdf_cache = PDFCache(config.cache_dir)
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Clear cache if requested
    if args.clear_cache:
        pdf_cache.clear_cache()
    
    # Override main function for test runs
    if args.test_run:
        original_main = main
        def test_main():
            logger.info(f"Running in test mode with {args.test_run} PDFs")
            try:
                with open(config.pdf_urls_file, 'r', encoding='utf-8') as f:
                    pdf_list = list(csv.DictReader(f))[:args.test_run]
            except FileNotFoundError:
                logger.error(f"Input file not found: '{config.pdf_urls_file}'")
                return
            
            logger.info(f"Processing {len(pdf_list)} PDFs in test mode")
            start_time = time.time()
            summaries, references = process_pipeline(pdf_list)
            processing_time = time.time() - start_time
            
            if summaries:
                write_artifacts(summaries, references)
                logger.info(f"Test run completed: {len(summaries)} PDFs in {processing_time:.1f}s")
        
        test_main()
    else:
        main()
