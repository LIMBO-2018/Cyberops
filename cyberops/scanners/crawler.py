"""Safe web crawler using standard library."""
import re
import urllib.robotparser
from urllib.parse import urljoin, urlparse, urldefrag
from html.parser import HTMLParser
from typing import Set, List, Dict, Any, Optional
import time

from cyberops.utils.networking import safe_request
from cyberops.core.exceptions import NetworkError


class LinkExtractor(HTMLParser):
    """Extract links and resources from HTML."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: List[str] = []
        self.scripts: List[str] = []
        self.stylesheets: List[str] = []
        self.forms: List[Dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: List[tuple]):
        attrs_dict = dict(attrs)

        if tag == "a" and "href" in attrs_dict:
            self.links.append(urljoin(self.base_url, attrs_dict["href"]))

        elif tag == "script" and "src" in attrs_dict:
            self.scripts.append(urljoin(self.base_url, attrs_dict["src"]))

        elif tag == "link" and attrs_dict.get("rel") == "stylesheet" and "href" in attrs_dict:
            self.stylesheets.append(urljoin(self.base_url, attrs_dict["href"]))

        elif tag == "form":
            form = {"action": attrs_dict.get("action", ""), "method": attrs_dict.get("method", "get").upper()}
            self.forms.append(form)

    def error(self, message: str):
        pass


class WebCrawler:
    """Safe, same-domain web crawler."""

    def __init__(self, timeout: float = 10.0, max_size: int = 5 * 1024 * 1024,
                 user_agent: str = "CyberOps/1.0"):
        self.timeout = timeout
        self.max_size = max_size
        self.user_agent = user_agent

    def crawl(self, start_url: str, max_depth: int = 2, max_pages: int = 100,
              respect_robots: bool = True, progress_callback=None) -> Dict[str, Any]:
        """Crawl a website starting from URL."""
        start_url = self._normalize_url(start_url)
        base_domain = urlparse(start_url).netloc

        # Check robots.txt
        robots_allowed = True
        if respect_robots:
            robots_allowed = self._check_robots(start_url)

        visited: Set[str] = set()
        to_visit: List[tuple] = [(start_url, 0)]  # (url, depth)
        pages: List[Dict[str, Any]] = []
        all_links: Set[str] = set()
        all_scripts: Set[str] = set()
        all_stylesheets: Set[str] = set()
        all_forms: List[Dict[str, Any]] = []

        while to_visit and len(pages) < max_pages:
            url, depth = to_visit.pop(0)

            if url in visited or depth > max_depth:
                continue

            visited.add(url)

            if progress_callback:
                progress_callback(len(pages), max_pages, url)

            # Fetch page
            result = safe_request(
                url, timeout=self.timeout, max_size=self.max_size,
                headers={"User-Agent": self.user_agent}
            )

            if not result["success"]:
                pages.append({
                    "url": url, "depth": depth, "status": result.get("status"),
                    "error": result.get("error", ""), "links": [], "forms": [],
                    "scripts": [], "stylesheets": [],
                })
                continue

            # Parse HTML
            content_type = result.get("content_type", "")
            if "text/html" not in content_type and "application/xhtml" not in content_type:
                continue

            try:
                html = result["content"].decode("utf-8", errors="ignore")
            except Exception:
                continue

            extractor = LinkExtractor(url)
            try:
                extractor.feed(html)
            except Exception:
                pass

            # Filter same-domain links
            same_domain_links = []
            for link in extractor.links:
                clean_link = self._normalize_url(link)
                if urlparse(clean_link).netloc == base_domain and clean_link not in visited:
                    same_domain_links.append(clean_link)
                    if clean_link not in visited:
                        to_visit.append((clean_link, depth + 1))

            pages.append({
                "url": url,
                "depth": depth,
                "status": result["status"],
                "content_type": content_type,
                "links": same_domain_links,
                "forms": extractor.forms,
                "scripts": extractor.scripts,
                "stylesheets": extractor.stylesheets,
            })

            all_links.update(same_domain_links)
            all_scripts.update(extractor.scripts)
            all_stylesheets.update(extractor.stylesheets)
            all_forms.extend(extractor.forms)

        return {
            "start_url": start_url,
            "base_domain": base_domain,
            "robots_allowed": robots_allowed,
            "pages_crawled": len(pages),
            "max_depth": max_depth,
            "max_pages": max_pages,
            "pages": pages,
            "summary": {
                "unique_links": len(all_links),
                "unique_scripts": len(all_scripts),
                "unique_stylesheets": len(all_stylesheets),
                "forms_found": len(all_forms),
            },
        }

    def _normalize_url(self, url: str) -> str:
        """Normalize URL by removing fragment."""
        url, _ = urldefrag(url)
        return url

    def _check_robots(self, url: str) -> bool:
        """Check robots.txt allowance."""
        try:
            parsed = urlparse(url)
            robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
            rp = urllib.robotparser.RobotFileParser()
            rp.set_url(robots_url)
            rp.read()
            return rp.can_fetch(self.user_agent, url)
        except Exception:
            return True  # Allow if robots.txt cannot be fetched
