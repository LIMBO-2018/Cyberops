"""Asset inventory command."""
from typing import Optional, List

from cyberops.storage.repositories import asset_repo
from cyberops.core.models import Asset
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("assets", help="Asset inventory")
    sub = parser.add_subparsers(dest="assets_cmd")

    sub.add_parser("list", help="List assets")
    p_show = sub.add_parser("show", help="Show asset")
    p_show.add_argument("id", type=int, help="Asset ID")
    p_add = sub.add_parser("add", help="Add asset")
    p_add.add_argument("value", help="Asset value")
    p_add.add_argument("--type", default="domain", choices=["domain", "hostname", "ip", "url", "network", "service"])
    p_add.add_argument("--tags", default="", help="Tags")
    p_add.add_argument("--notes", default="", help="Notes")
    p_rm = sub.add_parser("remove", help="Remove asset")
    p_rm.add_argument("id", type=int, help="Asset ID")
    p_search = sub.add_parser("search", help="Search assets")
    p_search.add_argument("query", help="Search query")

    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    cmd = getattr(args, "assets_cmd", "list")

    if cmd == "list" or cmd is None:
        assets = asset_repo.get_all()
        if args.json:
            print(__import__("json").dumps([a.to_dict() for a in assets], indent=2))
        else:
            formatter.print(f"Assets: {len(assets)}")
            rows = [[a.id, a.type, a.value, a.last_seen or "N/A"] for a in assets]
            formatter.print_table("Assets", ["ID", "Type", "Value", "Last Seen"], rows)

    elif cmd == "show":
        asset = asset_repo.get_by_id(args.id)
        if not asset:
            formatter.print_error("Asset not found")
            return 1
        if args.json:
            print(__import__("json").dumps(asset.to_dict(), indent=2))
        else:
            formatter.print(f"Asset #{asset.id}")
            for k, v in asset.to_dict().items():
                formatter.print(f"  {k}: {v}")

    elif cmd == "add":
        asset = Asset(value=args.value, type=args.type, tags=args.tags, notes=args.notes)
        aid = asset_repo.create(asset)
        formatter.print_success(f"Added asset #{aid}")

    elif cmd == "remove":
        asset_repo.delete(args.id)
        formatter.print_success(f"Removed asset #{args.id}")

    elif cmd == "search":
        results = asset_repo.search(args.query)
        if args.json:
            print(__import__("json").dumps([r.to_dict() for r in results], indent=2))
        else:
            formatter.print(f"Found {len(results)} assets")
            rows = [[a.id, a.type, a.value] for a in results]
            formatter.print_table("Results", ["ID", "Type", "Value"], rows)

    return 0
