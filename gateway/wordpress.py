"""Fixed WP-CLI inventory for an administrator-configured site and installation."""
import json
import re
from urllib.parse import urlsplit


def sites(value):
    result = {}
    for entry in filter(None, value.split(",")):
        domain, address, path = entry.split(":")
        if (domain in result or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]",domain)
                or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",address)
                or not re.fullmatch(r"/?[A-Za-z0-9_][A-Za-z0-9_./-]{0,250}", path)
                or ".." in path or "//" in path):
            raise ValueError("Invalid WordPress site")
        result[domain] = (address, path)
    return result


def plugin_command(domain, path):
    # All arguments come from validated site settings. Avoid project-level WP-CLI config.
    root = path if path.startswith("/") else '"$HOME"/' + path
    cli = ('WP_CLI_CONFIG_PATH=/dev/null wp --skip-plugins --skip-themes --skip-packages '
           '--no-color --path="$root"')
    return (f'root={root} && test -f "$root/wp-load.php" && cd / && '
            f'home=$({cli} option get home) && '
            f'printf "%s\\n" "$home" && {cli} plugin list --skip-update-check '
            '--fields=name,status,version,update,update_version,auto_update --format=json')


def plugins(result, domain):
    if result["uncertain"] or result["truncated"] or result["exit_code"] != 0:
        return {"error":"wp_unavailable", "exit_code":result["exit_code"],
                "truncated":result["truncated"], "timed_out":result["timed_out"]}
    home, body = result["stdout"].split("\n", 1)
    url = urlsplit(home)
    if url.scheme not in ("https","http") or url.hostname not in (domain, "www."+domain):
        raise PermissionError("WordPress site mismatch")
    rows = json.loads(body)
    if not isinstance(rows, list) or len(rows) > 500:
        raise ValueError("Invalid inventory")
    fields = ("name","status","version","update","update_version","auto_update")
    items = []
    for row in rows:
        item = {field:row.get(field) or "" for field in fields}
        if (not item["name"] or not item["status"] or
                not all(isinstance(v,str) and re.fullmatch(r"[a-zA-Z0-9._+ /-]{0,160}", v) for v in item.values())):
            raise ValueError("Invalid plugin data")
        items.append(item)
    return {"site":domain,"count":len(items),"plugins":items}
