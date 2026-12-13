"""iProxy IPv4 transparent proxy. No changes to fw4, dnsmasq or network UCI."""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import regional
import lanaccess

TABLE = "iproxy"
MARK = "0x49505258"
POLICY = "17531"
PROTO = "193"
RULE = ("pref", POLICY, "fwmark", MARK, "lookup", POLICY, "protocol", PROTO)
ROUTE = ("local", "default", "dev", "lo", "table", POLICY, "proto", PROTO)
L4 = "meta l4proto { tcp, udp }"


def _run(*args, data=None):
    p = subprocess.run(args, input=data, text=True, capture_output=True, timeout=8,
                       env=dict(os.environ, LC_ALL="C"))
    # Some iproute2 versions return success after an interrupted dump.
    if p.returncode or (args[0] == "ip" and "show" in args and p.stderr.strip()):
        detail = p.stderr.strip().splitlines() or ["命令执行失败"]
        raise RuntimeError(args[0] + " " + detail[0][:160])
    return p.stdout


def _options(main):
    lan = main.get("lan", "br-lan")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", lan) or lan in ("lo", ".", ".."):
        raise ValueError("无效的 LAN 设备名")
    transparent = str(main.get("transparent", "1")) == "1"
    strict = str(main.get('strict_exit','0'))=='1'
    if strict:transparent=True
    guard = transparent and (strict or str(main.get("kill_switch", "1")) == "1")
    socks = 0
    if str(main.get("socks_lan", "0")) == "1":
        socks = int(main.get("socks_port", 1080))
        if not 1024 <= socks <= 65535 or 17530 <= socks <= 17535:
            raise ValueError("SOCKS5 端口不合法或被内部服务占用")
    return lan, transparent, guard, socks


def _devices(main):
    """Return ordered validated nft match clauses. Only a MAC can identify v6."""
    default = main.get("device_default", "global")
    clients = main.get("_clients", [])
    allowed = ("global", "direct", "block", "proxy")
    if default not in allowed or not isinstance(clients, list):
        raise ValueError("设备默认策略或规则表无效")
    seen, result = set(), []
    for row in clients:
        if not isinstance(row, dict) or row.get("action") not in allowed:
            raise ValueError("设备规则动作无效")
        key = row.get("id", "")
        if not isinstance(key, str):
            raise ValueError("设备标识无效")
        key = key.lower()
        mac = bool(re.fullmatch(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", key))
        if not mac:
            try:
                key = str(ipaddress.IPv4Address(key))
            except ValueError:
                raise ValueError("设备标识应为 MAC 或 IPv4 地址") from None
        if key in seen:
            continue
        seen.add(key)
        action = row["action"]
        # Explicit MAC direct is the sole exemption to the IPv6 block.
        prefix = "ether saddr " if mac else "ip saddr "
        if mac and action != "direct":
            prefix = "meta nfproto ipv4 " + prefix
        result.append((prefix + key, action))
    return default, result


def _plan(main, mode):
    """Produce a single atomic nft transaction and its expected chain/rule shape."""
    if mode not in ("lock", "live"):
        raise ValueError("无效的防火墙工作模式")
    lan, transparent, guard, socks = _options(main)
    live = mode == "live"
    intercepted = transparent and live
    locked = guard and not live
    # In selective lock only the already-authorized kernel fast path survives.
    # Never infer a direct route from a connection list or open a core listener.
    fast = (intercepted or (locked and main.get('kill_mode')=='selective')) and regional.fastpath(main)
    src = 'iifname "' + lan + '"'
    default, devices = _devices(main) if transparent else ("global", [])
    actions = {default} | {action for _, action in devices}
    ports = [17530, 17531, 17532, 17533, 17534, 17535]
    if socks:
        ports.append(socks)
    ports = "{ " + ", ".join(map(str, ports)) + " }"
    chains = {}
    rules = []
    local_routes=lanaccess.resolve(main,mode) if transparent else ()
    # Only the forwarding path can bypass the local core. The existing DNS
    # interception and device-block verdicts retain priority.
    local_forward=[f'ip daddr {net} oifname "{dev}" goto local_service' for net,dev in local_routes]
    local_proxy=[f'ip daddr {net} {L4} th dport 853 goto local_dns_denied' for net,dev in local_routes]+[f'ip daddr {net} fib daddr oifname "{dev}" return' for net,dev in local_routes]
    fast_rules=[]
    if fast:
        # A fixed snapshot is shared by core and nft. Only global-policy
        # TCP/UDP can bypass; blocked ports and DNS still enter core policy.
        rules.append("set region_v4 { type ipv4_addr; flags interval; elements = { " + ", ".join(regional.cidrs()) + " }; }")
        denied=["53"]
        if str(main.get("block_stun","1"))=="1":denied.extend(["3478-3481","5349","19302-19309"])
        if str(main.get("block_dot","1"))=="1":denied.append("853")
        for proto in ("tcp","udp"):
            excluded=denied+(["443"] if proto=="udp" and str(main.get("block_quic","0"))=="1" else [])
            fast_rules.append(f"ip daddr @region_v4 meta l4proto {proto} {proto} dport != {{ "+", ".join(excluded)+" } return")
    def chain(name, hook, priority, items, kind="filter"):
        chains[name] = len(items)
        rules.append(f"chain {name} {{")
        if hook:
            rules.append(f"  type {kind} hook {hook} priority {priority}; policy accept;")
        rules.extend("  " + item for item in items)
        rules.append("}")

    def dispatch(verdicts, v6=None):
        # Each action is a terminal verdict or goto. Returning from the target
        # ends this base chain, so a later rule cannot override an earlier hit.
        out = [f"{test} {verdicts[action]}" for test, action in devices]
        if v6 is not None:
            out.append("meta nfproto ipv6 " + v6)
        return out + [verdicts[default]]

    deny_ports = f"{L4} th dport {ports} drop"
    inlet = ['iifname "lo" return', f'iifname != "{lan}" ' + deny_ports,
             f'iifname != "{lan}" return']
    if not transparent:
        if socks:
            inlet.append(f"meta nfproto ipv4 {L4} th dport {socks} return")
        inlet.append(deny_ports)
    else:
        # A TPROXY hit preserves the destination port. Do not misclassify
        # these sockets as a direct request addressed to the router itself.
        if intercepted:
            inlet.append(f"meta mark {MARK} return")
        reject_dns = f"{L4} th dport 53 drop"
        chain("in_direct", None, None, [deny_ports])
        chain("in_block", None, None, [reject_dns, deny_ports])
        for action in ("global", "proxy"):
            if action not in actions:
                continue
            access = [reject_dns] if (locked or intercepted) else []
            if intercepted:
                access.append(f"{L4} th dport 17530 return")
            if action == "global" and socks and not locked:
                access.append(f"{L4} th dport {socks} return")
            chain("in_" + action, None, None, access + [deny_ports])
        inlet += dispatch({a: "goto in_" + a for a in actions}, "goto in_block")
    chain("inlet", "input", -180, inlet)

    if transparent:
        # Only direct exceptions bypass the forwarding guard. IPv6 is denied
        # even when an IPv4-only rule or the default action grants direct access.
        if guard and "direct" not in actions and not fast and not local_routes:
            chain("guard", "forward", -180, [src + " drop"])
        else:
            if guard:
                plain = "drop"
            elif intercepted:
                chain("avoid_dns", None, None, [f"{L4} th dport 53 drop"])
                plain = "goto avoid_dns"
            else:
                plain = "return"
            verdicts = {"direct":"return", "block":"drop", "global":plain, "proxy":plain}
            if guard and local_routes:
                # Do not permit recursive DNS/DoT to bypass the proxy through
                # a private resolver, even while the core is locked or stopped.
                chain("local_service",None,None,[f"{L4} th dport {{ 53, 853 }} drop","return"])
                chain("local_forward",None,None,local_forward+["drop"])
                verdicts["proxy"]="goto local_forward"
                verdicts["global"]="goto local_forward"
            if guard and fast:
                chain("region_forward",None,None,local_forward+fast_rules+["drop"])
                verdicts["global"]="goto region_forward"
            chain("guard" if guard else "dns_guard", "forward", -180,
                  [f'iifname != "{lan}" return'] + dispatch(verdicts, "drop"))

    if intercepted:
        # Before fw4 DNAT. Do not intercept services on the router, broadcast
        # DHCP, or multicast. Do not assume RFC1918 destinations are trusted.
        skip_local = [f'iifname != "{lan}" return', "meta nfproto != ipv4 return",
                      f"{L4} th dport 53 return",
                      "fib daddr type { local, broadcast, multicast } return",
                      "ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return"]
        if local_routes:chain("local_dns_denied",None,None,["drop"])
        jump = {"direct":"return", "block":"return"}
        for action, port in (("global", 17531), ("proxy", 17535)):
            if action in actions:
                jump[action] = "goto route_" + action
                chain("route_" + action, None, None, local_proxy + (fast_rules if fast and action=="global" else []) + [
                    f"meta l4proto {proto} tproxy to :{port} meta mark set {MARK} accept"
                    for proto in ("tcp","udp")])
        chain("proxy_v4", "prerouting", -145, skip_local + dispatch(jump))
        chain("redirect_dns", None, None, [f"{L4} th dport 53 redirect to :17530"])
        chain("dns_v4", "prerouting", -110, [
            f'iifname != "{lan}" return', "meta nfproto != ipv4 return",
            f"{L4} th dport != 53 return"] + dispatch(
            {"direct":"return", "block":"return", "global":"goto redirect_dns",
             "proxy":"goto redirect_dns"}), kind="nat")
    stamp = "iproxy_" + hashlib.sha256("\n".join(rules).encode()).hexdigest()[:16]
    rules.append("chain " + stamp + " { }")
    chains[stamp] = 0
    # 'add' (not 'create') also works if the table already exists. Replacing
    # it atomically removes stale base chain hooks and never flushes other tables.
    prefix = [f"add table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
    return "\n".join(prefix + rules + ["}", ""]), chains


def _state():
    data = json.loads(_run("nft", "-j", "list", "tables"))["nftables"]
    if not any(t.get("table", {}).get("family") == "inet" and
               t["table"]["name"] == TABLE for t in data):
        return None
    rows = json.loads(_run("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    chains = {r["chain"]["name"]: 0 for r in rows if "chain" in r}
    if not any(re.fullmatch("iproxy_[0-9a-f]{16}", k) for k in chains):
        raise RuntimeError("发现非本插件创建的同名 nft 表，已拒绝改写")
    for row in rows:
        if "rule" in row:
            chains[row["rule"]["chain"]] += 1
    return chains


def _ip_rows(*query):
    # iStoreOS may emit only "Dump terminated" for an unallocated table.
    # An interrupted full dump is not evidence that a route is absent.
    try:
        rows = json.loads(_run("ip", "-j", "-4", "-N", *query))
        if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
            raise ValueError()
        return rows
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError("无法完整读取 IPv4 策略路由，请检查 ip-full 和系统网络状态") from exc


def _same_mark(row):
    try:
        return int(str(row.get("fwmark", "")).split("/", 1)[0], 0) == int(MARK, 16)
    except ValueError:
        return False


def _routing():
    rules = _ip_rows("rule", "show")
    routes = [x for x in _ip_rows("route", "show", "table", "all")
              if str(x.get("table")) == POLICY]
    taken = [x for x in rules if str(x.get("priority")) == POLICY or
             str(x.get("table")) == POLICY or _same_mark(x)]
    # Match only the exact selectors created by this plugin. ip -N also
    # renders Linux RTN_LOCAL (2) and RT_SCOPE_HOST (254) as numbers.
    match_rule = any(str(x.get("priority")) == POLICY and str(x.get("table")) == POLICY
                     and _same_mark(x) and str(x.get("protocol")) == PROTO
                     and str(x.get("fwmark")).lower().partition("/")[2] in ("", "0xffffffff")
                     and str(x.get("fwmask", "0xffffffff")).lower() in ("0xffffffff", "4294967295")
                     and x.get("src") in ("all", "0.0.0.0/0")
                     and not (set(x) - {"priority", "table", "fwmark", "protocol", "src", "fwmask"})
                     for x in taken)
    match_route = any(str(x.get("type")) in ("2", "local")
                      and x.get("dst") in ("default", "0.0.0.0/0")
                      and x.get("dev") == "lo" and str(x.get("protocol")) == PROTO
                      and str(x.get("scope", "host")) in ("254", "host")
                      and not x.get("flags")
                      and not (set(x) - {"type", "dst", "dev", "table", "protocol", "scope", "flags"})
                      for x in routes)
    return match_rule, match_route, len(taken) > int(match_rule) or len(routes) > int(match_route)


def _route_setup():
    rule, route, conflict = _routing()
    if conflict:
        raise RuntimeError("策略路由冲突，请检查表/优先级 17531 及 fwmark " + MARK)
    if not route:
        _run("ip", "-4", "route", "add", *ROUTE)
    if not rule:
        _run("ip", "-4", "rule", "add", *RULE)
    if _routing() != (True, True, False):
        raise RuntimeError("策略路由未生效，检查 ip-full 和策略路由冲突")


class RouteError(RuntimeError):
    """Forwarding protection is kept if the route snapshot is unreadable."""


def _route_cleanup():
    try:
        _remove_owned_routes()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        raise RouteError("无法确认策略路由 17531 已清理") from exc


def _remove_owned_routes():
    rule, route, conflict = _routing()
    if not (rule or route):
        return
    if conflict:
        raise RuntimeError("策略路由 17531 存在冲突，已保留以免误删其他规则")
    for idx, kind, args in ((0, "rule", RULE), (1, "route", ROUTE)):
        if not (rule, route)[idx]:
            continue
        try:
            _run("ip", "-4", kind, "del", *args)
        except RuntimeError:
            # A concurrent cleanup may already have removed it. Confirm using
            # a new successful dump, never by swallowing an arbitrary error.
            if _routing()[idx]:
                raise
    if any(_routing()[:2]):
        raise RuntimeError("iProxy 策略路由 17531 清理后仍存在")


def _replace(plan):
    script, expected = plan
    if _state() != expected:
        _run("nft", "-f", "-", data=script)
        if _state() != expected:
            raise RuntimeError("nft 规则校验失败")


def apply(main, mode):
    """Apply lock BEFORE starting the core. Use off only AFTER stopping it."""
    if mode == "off":
        present = _state() is not None
        _route_cleanup()
        if present:
            _run("nft", "delete", "table", "inet", TABLE)
        return
    plan = _plan(main, mode)
    lan, transparent, guard, _ = _options(main)
    if mode == "lock":
        _replace(plan)
        return
    if not os.path.exists("/sys/class/net/" + lan):
        raise RuntimeError("找不到 LAN 设备 " + lan + "，请填写实际设备名")
    if transparent:
        if guard and not intact(main, "live"):
            _replace(_plan(main, "lock"))
        _route_setup()
    _replace(plan)
    if not transparent:
        _route_cleanup()


def active():
    """Return whether an iProxy forwarding guard is actually present."""
    try:
        return bool((_state() or {}).get("guard"))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError, KeyError):
        return False


def intact(main, mode):
    try:
        if mode == "off":
            return _state() is None and _routing()[:2] == (False, False)
        if _state() != _plan(main, mode)[1]:
            return False
        if mode == "live":
            lan, transparent, _, _ = _options(main)
            return os.path.exists("/sys/class/net/" + lan) and (
                not transparent or _routing() == (True, True, False))
        return True
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError, KeyError):
        return False
