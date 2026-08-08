"""Config command."""
from typing import Any, Dict

from cyberops.core.config import CONFIG
from cyberops.utils.formatting import Formatter


def register(subparsers):
    parser = subparsers.add_parser("config", help="Configuration")
    sub = parser.add_subparsers(dest="config_cmd")
    sub.add_parser("show", help="Show configuration")
    p_set = sub.add_parser("set", help="Set configuration value")
    p_set.add_argument("key", help="Configuration key")
    p_set.add_argument("value", help="Configuration value")
    p_get = sub.add_parser("get", help="Get configuration value")
    p_get.add_argument("key", help="Configuration key")
    parser.set_defaults(func=run)


def run(args, formatter: Formatter) -> int:
    cmd = getattr(args, "config_cmd", "show")

    if cmd == "show" or cmd is None:
        config = CONFIG.to_dict()
        if args.json:
            print(__import__("json").dumps(config, indent=2))
        else:
            formatter.print("Configuration")
            for k, v in config.items():
                formatter.print(f"  {k}: {v}")

    elif cmd == "get":
        val = CONFIG.get(args.key)
        if args.json:
            print(__import__("json").dumps({args.key: val}, indent=2))
        else:
            formatter.print(f"{args.key}: {val}")

    elif cmd == "set":
        CONFIG.set(args.key, args.value)
        formatter.print_success(f"Set {args.key} = {args.value}")

    return 0
