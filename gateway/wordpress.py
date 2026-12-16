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
    # The configured root is validated by sites(). No shell input from MCP.
    root = path if path.startswith("/") else '"$HOME"/' + path
    return 'root=' + root + r"""
test -f "$root/wp-load.php" && cd "$root" || exit 41
for conf in wp-cli.yml wp-cli.local.yml ../wp-cli.yml ../wp-cli.local.yml; do
    test ! -f "$conf" || exit 42
done
wp_bin=$(command -v wp) || exit 43
export WP_CLI_CONFIG_PATH=/nonexistent-jff-wp-cli.yml
php_bin=
for ver in 8.4 8.3 8.2 8.5 8.1; do
    short=$(printf '%s' "$ver" | tr -d .)
    for candidate in /usr/bin/php"$ver" /usr/local/bin/php"$ver" /usr/bin/php"$short" /usr/local/bin/php"$short" /opt/php"$short"/bin/php /opt/php"$ver"/bin/php /usr/local/php"$ver"/bin/php /usr/local/php"$short"/bin/php /opt/plesk/php/"$ver"/bin/php /opt/alt/php"$short"/usr/bin/php; do
        if test -x "$candidate"; then php_bin=$candidate; break 2; fi
    done
done
if test -n "$php_bin"; then
    for phar in "$wp_bin" /usr/local/bin/wp-cli.phar /usr/bin/wp-cli.phar /usr/local/lib/wp-cli.phar; do
        test -f "$phar" || continue
        if head -c 1024 "$phar" | grep -q '<[?]php'; then
            wp_bin=$phar
            break
        fi
    done
fi
printf 'JFF_RUNTIME=%s,%s\\n' "$wp_bin" "$php_bin"
php -r 'echo "JFF_DEFAULT=",PHP_VERSION,PHP_EOL;' 2>/dev/null
cli() {
    set -- "$wp_bin" --skip-plugins --skip-themes --skip-packages --no-color --path="$root" "$@"
    if test -n "$php_bin" && head -c 1024 "$wp_bin" | grep -q '<[?]php'; then
        "$php_bin" -d memory_limit=256M "$@"
    else
        "$@"
    fi
}
home=$(cli option get home 2>&1) || { printf '%s' "$home"; exit 44; }
printf '%s\n' "$home"
cli plugin list --skip-update-check --fields=name,status,version,update,update_version,auto_update --format=json 2>&1 || exit 45
"""


def failure(result):
    stages = {41:"path",42:"project_config",43:"wp_not_found",44:"home",45:"plugin_list"}
    data = result["stdout"].lower()
    categories = ("memory size","syntax error","undefined function","undefined constant",
                  "uncaught typeerror","uncaught error","php version","requires php","permission denied",
                  "not found","database connection","open_basedir","fatal error","parse error",
                  "not a wordpress installation","unknown parameter","invalid field","wp-config.php",
                  "wp-cli.yml","not installed","command not found","could not open input file")
    runtime = re.search(r"(?m)^jff_runtime=(/[a-z0-9._/-]+),([a-z0-9._/-]*)$",data)
    default = re.search(r"(?m)^jff_default=([0-9.]+)$", data)
    return {"runtime":runtime.groups() if runtime else None,
            "default_php":default[1] if default else None,
            "error":"wp_unavailable", "exit_code":result["exit_code"],
            "stage":stages.get(result["exit_code"], "transport"),
            "indicators":[key for key in categories if key in data],
            "truncated":result["truncated"], "timed_out":result["timed_out"]}


def plugins(result, domain):
    if result["uncertain"] or result["truncated"] or result["exit_code"] != 0:
        return failure(result)
    lines = result["stdout"].splitlines()
    homes = [line for line in lines if line.startswith(("https://","http://"))]
    bodies = [line for line in lines if line.startswith("[{") or line == "[]"]
    if len(homes) != 1 or len(bodies) != 1:
        return failure(result)
    home, body = homes[0], bodies[0]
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
