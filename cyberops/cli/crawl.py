"""Crawler command."""
from typing import Optional, Callable

from cyberops.scanners.crawler import WebCrawler
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("crawl", help="Safe web crawler")
    parser.add_argument("url", help="Start URL")
    parser.add_argument("--depth", type=int, default=2, help="Max depth")
    parser.add_argument("--max-pages", type=int, default=100, help="Max pages")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    crawler = WebCrawler(timeout=args.timeout)
    try:
        def progress(current, total, url):
            if not args.json and not args.quiet:
                formatter.print(f"  [{current}/{total}] {url[:60]}...")

        result = crawler.crawl(args.url, max_depth=args.depth, max_pages=args.max_pages, progress_callback=progress)

        if args.json:
            print(__import__("json").dumps(result, indent=2, default=str))
        else:
            formatter.print(f"Crawl Results: {result['base_domain']}")
            formatter.print(f"Pages crawled: {result['pages_crawled']}")
            formatter.print(f"Unique links: {result['summary']['unique_links']}")
            formatter.print(f"Scripts: {result['summary']['unique_scripts']}")
            formatter.print(f"Forms: {result['summary']['forms_found']}")
            if result["pages"]:
                rows = []
                for p in result["pages"][:20]:
                    rows.append([p["depth"], p.get("status", "ERR"), p["url"][:50]])
                formatter.print_table("Pages", ["Depth", "Status", "URL"], rows)
        return 0
    except Exception as e:
        if args.json:
            print(__import__("json").dumps({"error": str(e)}))
        else:
            formatter.print_error(f"Crawl failed: {e}")
        return 1
