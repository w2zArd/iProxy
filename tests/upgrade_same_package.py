"""Cross-check two real IPK archives without installing or executing their code.
Run: python3 -B tests/upgrade_same_package.py old.ipk new.ipk
"""
import argparse
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

BASE_HASH = "fb0e1137d562655a92f123df53eb01f15d7400195c57c50d74960a36cf31afe8"
PACKAGE = "luci-app-iproxy"
CONF = "etc/config/iproxy"
CORE = "usr/libexec/iproxy/mihomo"
RPC = "usr/libexec/rpcd/iproxy"
ACL = "usr/share/rpcd/acl.d/luci-app-iproxy.json"
MENU = "usr/share/luci/menu.d/luci-app-iproxy.json"
VIEW = "www/luci-static/resources/view/iproxy.js"
SERVICE = "usr/libexec/iproxy/service.py"
CACHED = "etc/iproxy/cache/" + "a"*64 + ".json"


def files(compressed):
    result = {}
    with tarfile.open(fileobj=io.BytesIO(compressed), mode="r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            assert not name.startswith("/") and ".." not in name.split("/"), name
            if member.isdir():
                continue
            assert member.isfile() and not member.uid and not member.gid and name not in result, name
            blob = archive.extractfile(member).read()
            result[name] = (hashlib.sha256(blob).digest() if name == CORE else blob, member.mode)
    return result


def read_package(path, version):
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if version == "2.2.1-r1":
        assert digest == BASE_HASH, "Expected the original distributed 2.2.1-r1 archive"
    bundle = files(raw)
    assert bundle["debian-binary"][0] == b"2.0\n"
    control = files(bundle["control.tar.gz"][0])
    data = files(bundle["data.tar.gz"][0])
    meta = BytesParser().parsebytes(control["control"][0])
    assert (meta["Package"], meta["Architecture"], meta["Version"]) == (PACKAGE,"x86_64",version)
    assert control["conffiles"][0].split() == [("/" + CONF).encode()]
    assert data[CONF][1] == 0o600 and b"option schema '4'" in data[CONF][0]
    assert data["usr/share/iproxy/default-config"][0] == data[CONF][0]
    for name in (CORE, RPC, "etc/init.d/iproxy"):
        assert data[name][1] == 0o755, name
    assert b"admin/services/iproxy" in data[MENU][0] and b"iproxy" in data[VIEW][0]
    assert all(x in data[SERVICE][0] for x in (b"/etc/iproxy/cache", b"/var/run/iproxy", b"/etc/init.d/iproxy"))
    assert all("istar" not in n.lower() for n in data)
    assert not any(n.startswith(("etc/iproxy/cache/", "var/run/iproxy/")) for n in data)
    print(path.name, digest)
    return meta, control, data


def methods(data):
    acl = json.loads(data[ACL][0])
    assert set(acl) == {PACKAGE}
    rights = acl[PACKAGE]
    assert rights["read"]["uci"] == rights["write"]["uci"] == ["iproxy"]
    assert set(rights["read"]["ubus"]) == {"iproxy"}
    assert set(rights["write"]["ubus"]) == {"uci", "iproxy"}
    assert set(rights["write"]["ubus"]["uci"]) == {"commit","revert"}
    read = set(rights["read"]["ubus"]["iproxy"])
    write = set(rights["write"]["ubus"]["iproxy"])
    assert read == {"status", "catalog", "logs"} and not read & write
    rpc = data[RPC][0].decode()
    # This package declares the schema in a literal JSON string in its list case.
    declared = json.loads(re.search(r"""'([{].+[}])'""",rpc).group(1))
    assert set(declared) == read | write, "rpcd and ACL methods differ"
    for method in write:
        assert declared[method] == {} and re.search(r"(?<![\w])"+method+r"(?:\||\))",rpc), method
    return declared, write


def settings_fixture(old, new):
    # Simulate an overlay respecting the declared conffile. Runtime cache files
    # must remain outside both package manifests. Do not touch the host filesystem.
    custom = old[CONF][0].replace(b"option lan 'br-lan'", b"option lan 'eth0'")
    custom += (b"\toption post_id '00000000000000000000000000000001'\n"
               b"\tlist bypass_domains 'example.test'\n"
               b"config source 'feed'\n\toption url 'https://example.test/sub'\n")
    saved = {CONF: (custom, 0o600), CACHED: (b'{"node_schema":5,"nodes":[]}', 0o600)}
    overlay = {**old, **saved}
    assert custom != old[CONF][0] and old[CONF] == new[CONF]
    overlay.update({key: value for key,value in new.items() if key != CONF})
    assert all(overlay[key] == item for key,item in saved.items())
    assert overlay[RPC] == new[RPC] and overlay[ACL] == new[ACL]


def main():
    if not __debug__:
        raise SystemExit("Run without -O so all checks are active")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old",type=Path)
    parser.add_argument("new",type=Path)
    args = parser.parse_args()
    before, oldctl, old = read_package(args.old,"2.2.1-r1")
    after, newctl, new = read_package(args.new,"2.2.2-r1")
    for key in ("Depends","Conflicts","Provides","Replaces"):
        assert before[key] == after[key], key
    assert old.keys() <= new.keys(), old.keys()-new.keys()
    assert oldctl.keys() == newctl.keys()
    for name in ("postinst","prerm","postrm"):
        assert oldctl[name] == newctl[name] and newctl[name][1] == 0o755, name
    for name in (CORE, MENU, CONF, "etc/init.d/iproxy", "usr/libexec/iproxy/firewall.py"):
        assert old[name] == new[name], name
    old_rpc, old_write = methods(old)
    new_rpc, new_write = methods(new)
    assert len(old_rpc) == 15 and old_rpc == new_rpc
    extra = new_write - old_write
    assert not extra and new[RPC] == old[RPC] and new[ACL] == old[ACL], extra
    assert new["www/luci-static/resources/iproxy/privacy.js"] == old["www/luci-static/resources/iproxy/privacy.js"]
    assert new["usr/libexec/iproxy/dnsquality.py"][0]
    assert new.keys() - old.keys() == {"usr/share/iproxy/LICENSES/GPL-3.0.txt"}
    assert after["License"] == "MIT AND GPL-3.0-only"
    assert new["usr/share/iproxy/LICENSES/GPL-3.0.txt"] == old["usr/share/iproxy/LICENSE"]
    assert new["usr/share/iproxy/LICENSE"][0].startswith(b"MIT License")
    changed = {key for key in old if old[key] != new[key]}
    allowed = {"usr/libexec/iproxy/app_meta.py", "usr/libexec/iproxy/service.py", "usr/share/iproxy/NOTICE", "usr/share/iproxy/LICENSE", VIEW, "www/luci-static/resources/iproxy/theme.js", "www/luci-static/resources/iproxy/settings.js"}
    assert changed == allowed, changed
    print("PASS release payload change scope", sorted(changed))
    assert b"require iproxy.privacy" in new[VIEW][0]
    settings_fixture(old, new)
    print("PASS same package, x86_64, dependencies, core, menu, service, firewall, hooks and schema 4")
    print("PASS RPC compatibility and admin-only additions", ", ".join(sorted(extra)))
    print("PASS simulated overlay retained modified UCI and cache. No opkg, hooks or router runtime executed.")


if __name__ == "__main__":
    main()
