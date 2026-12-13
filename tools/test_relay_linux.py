"""Drive DHCPv6, RA and NDP across veth links in private network namespaces."""

from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


LINKS = {
    "wan0": ("uw0", "fe80::1", "fe80::2", "2001:db8:10::1", "2001:db8:10::2"),
    "wan1": ("uw1", "fe80::11", "fe80::12", "2001:db8:11::1", "2001:db8:11::2"),
    "lan0": ("ul0", "fe80::21", "fe80::22", "2001:db8:20::1", "2001:db8:20::2"),
    "lan1": ("ul1", "fe80::31", "fe80::32", "2001:db8:30::1", "2001:db8:30::2"),
}
ALL_NODES = "ff02::1"
ALL_ROUTERS = "ff02::2"
DHCP_RELAY = "ff02::1:2"
DHCP_SERVER = "ff05::1:3"
PREFIX = "2001:db8:20::"
LAN_CLIENT = LINKS["lan0"][4]
WAN_TARGET = LINKS["wan0"][4]


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True).strip()


def hardware_address(device):
    return json.loads(ip("-j", "link", "show", "dev", device))[0]["address"]


def sysctl(device, setting):
    return Path(f"/proc/sys/net/ipv6/conf/{device}/{setting}")


@contextmanager
def namespace(target, origin):
    os.setns(target, os.CLONE_NEWNET)
    try:
        yield
    finally:
        os.setns(origin, os.CLONE_NEWNET)


@contextmanager
def peers():
    peer = subprocess.Popen(["unshare", "--net", "--", "sh", "-c", "echo ready; exec sleep infinity"],
                            stdout=subprocess.PIPE, text=True)
    try:
        assert peer.stdout.readline().strip() == "ready", "could not create the peer namespace"
        with open("/proc/self/ns/net", "rb") as origin, open(f"/proc/{peer.pid}/ns/net", "rb") as target:
            assert os.fstat(origin.fileno()).st_ino != os.fstat(target.fileno()).st_ino
            yield peer.pid, target, origin
    finally:
        peer.terminate()
        peer.wait(timeout=5)
        peer.stdout.close()


def links(peer_pid, target, origin):
    sysctl("all", "forwarding").write_text("1\n")
    sysctl("default", "forwarding").write_text("1\n")
    ip("link", "set", "lo", "up")
    relay_macs = {}
    for name, (peer, local_ll, _, local_global, _) in LINKS.items():
        ip("link", "add", name, "type", "veth", "peer", "name", peer)
        ip("link", "set", peer, "netns", str(peer_pid))
        ip("link", "set", name, "addrgenmode", "none")
        sysctl(name, "accept_ra").write_text("0\n")
        sysctl(name, "proxy_ndp").write_text("0\n")
        ip("-6", "addr", "add", f"{local_ll}/64", "dev", name, "nodad")
        ip("-6", "addr", "add", f"{local_global}/64", "dev", name, "nodad")
        ip("link", "set", name, "up")
        relay_macs[name] = hardware_address(name)
    with namespace(target, origin):
        ip("link", "set", "lo", "up")
        for name, (peer, local_ll, peer_ll, _, peer_global) in LINKS.items():
            ip("link", "set", peer, "addrgenmode", "none")
            sysctl(peer, "accept_ra").write_text("0\n")
            ip("-6", "addr", "add", f"{peer_ll}/64", "dev", peer, "nodad")
            ip("-6", "addr", "add", f"{peer_global}/64", "dev", peer, "nodad")
            ip("link", "set", peer, "up")
            seed(local_ll, peer, relay_macs[name])
        peer_info = {name: (socket.if_nametoindex(peer), hardware_address(peer))
                     for name, (peer, *_) in LINKS.items()}
    for name, (_, _, peer_ll, _, _) in LINKS.items():
        seed(peer_ll, name, peer_info[name][1])
    return peer_info


def peer_socket(target, origin, name, port=None, group=None):
    peer = LINKS[name][0]
    with namespace(target, origin):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) if port is None else socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            idx = socket.if_nametoindex(peer)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, peer.encode() + b"\0")
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            if port is not None:
                sock.bind(("::", port))
            else:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
            if group:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", idx))
        except BaseException:
            sock.close()
            raise
    return sock


def matching(sock, accept, timeout=5):
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            data, control, _, address = sock.recvmsg(8192, 128)
        except TimeoutError:
            return None
        if accept(data):
            return data, control, address
    return None


def wait_for(condition, reason, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError(reason)


def route(address, protocol):
    return json.loads(ip("-6", "-j", "route", "show", "exact", f"{address}/128", "proto", str(protocol)))


def proxy(address, device):
    return ip("-6", "neigh", "show", "proxy", "to", address, "dev", device)


def seed(address, name, mac):
    ip("-6", "neigh", "replace", address, "lladdr", mac, "nud", "permanent", "dev", name)


def ra(prefix, seconds, mac):
    header = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0x40, 1800, 0, 0)
    source_option = b"\x01\x01" + bytes.fromhex(mac.replace(":", ""))
    pio = struct.pack("!BBBBIII16s", 3, 4, 64, 0xc0, seconds, seconds // 2, 0, ipaddress.IPv6Address(prefix).packed)
    return header + source_option + pio


def send_icmp(sock, index, destination, packet):
    sock.sendto(packet, (destination, 0, 0, index))


def solicit_neighbor(sock, index, address, mac):
    target = ipaddress.IPv6Address(address)
    group = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | (int(target) & 0xffffff))
    message = struct.pack("!BBHI16s", 135, 0, 0, 0, target.packed) + b"\x01\x01" + bytes.fromhex(mac.replace(":", ""))
    send_icmp(sock, index, str(group), message)


class Relay:
    def __init__(self, command, config_path, log_path):
        self.command = [*command, "-f", "-c", str(config_path)]
        self.log = log_path
        self.proc = None

    def start(self):
        with self.log.open("a") as log:
            self.proc = subprocess.Popen(self.command, stdout=log, stderr=log)
        def listening():
            sockets = ip_ss(self.proc.pid)
            return self.proc.poll() is None and len(sockets) == len(LINKS)
        wait_for(listening, "required DHCPv6 listeners did not start")

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def ip_ss(pid):
    output = subprocess.check_output(["ss", "-H", "-6lunp"], text=True)
    listeners = []
    for line in output.splitlines():
        socket_fd = re.search(rf"pid={pid},fd=(\d+)", line)
        if socket_fd:
            listeners.append((line.split()[3], int(socket_fd.group(1))))
    return sorted(listeners)


def dhcp_roundtrip(target, origin, indices, transaction=b"\x12\x34\x56"):
    with (peer_socket(target, origin, "wan0", 547, DHCP_SERVER) as server,
          peer_socket(target, origin, "lan0", 546) as client,
          peer_socket(target, origin, "lan1", 546) as other):
        client.sendto(b"\x01" + transaction, (DHCP_RELAY, 547, 0, indices["lan0"][0]))
        result = matching(server, lambda packet: len(packet) >= 50 and packet[0] == 12 and packet[-3:] == transaction)
        assert result, "upstream did not receive a DHCPv6 Relay-Forward"
        forward, _, _ = result
        assert forward[1] == 0
        assert ipaddress.IPv6Address(forward[2:18]) == ipaddress.IPv6Address(LINKS["lan0"][3])
        assert ipaddress.IPv6Address(forward[18:34]) == ipaddress.IPv6Address(LINKS["lan0"][2])
        assert forward[34:38] == b"\x00\x12\x00\x04"
        assert struct.unpack("<I", forward[38:42])[0] == socket.if_nametoindex("lan0")
        assert forward[42:46] == b"\x00\x09\x00\x04"
        reply = b"\x07" + transaction
        # Routed replies have normal IP hop limits rather than the ND limit of 255.
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 64)
        server.sendto(b"\x0d" + forward[1:46] + reply, (LINKS["wan0"][1], 547, 0, indices["wan0"][0]))
        assert matching(client, lambda packet: packet == reply), "client did not receive the unwrapped DHCPv6 reply"
        assert not matching(other, lambda packet: packet == reply, 0.15), "DHCPv6 reply escaped the originating LAN"


def exercise(target, origin, indices, relay, config_path, config):
    def lookup(name):
        return indices[name]

    def type_is(kind):
        return lambda packet: packet[:1] == bytes([kind])

    with (peer_socket(target, origin, "wan0", group=ALL_ROUTERS) as wan0,
          peer_socket(target, origin, "wan1", group=ALL_ROUTERS) as wan1,
          peer_socket(target, origin, "lan0", group=ALL_NODES) as lan0,
          peer_socket(target, origin, "lan1", group=ALL_NODES) as lan1):
        iw0, mw0 = lookup("wan0")
        iw1, mw1 = lookup("wan1")
        il0, _ = lookup("lan0")
        il1, ml1 = lookup("lan1")
        assert matching(wan0, type_is(133)), "relay did not proactively solicit an upstream RA"
        assert matching(wan1, type_is(133)), "second upstream did not receive an initial solicitation"
        send_icmp(lan0, il0, ALL_ROUTERS, b"\x85" + b"\0" * 7)
        assert matching(wan0, type_is(133), 2), "downstream RS did not reach the upstream"
        print("PASS proactive and relayed router solicitations")

        valid_ra = ra(PREFIX, 120, mw0)
        wan0.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 64)
        send_icmp(wan0, iw0, ALL_NODES, valid_ra)
        assert not matching(lan0, type_is(134), 0.2), "RA with the wrong hop limit was relayed"
        wan0.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        send_icmp(wan0, iw0, ALL_NODES, valid_ra)
        for socket_, relay_name in [(lan0, "lan0"), (lan1, "lan1")]:
            result = matching(socket_, type_is(134))
            assert result, f"RA did not reach {relay_name}"
            packet, control, source = result
            mac = bytes.fromhex(hardware_address(relay_name).replace(":", ""))
            assert packet[18:24] == mac, "RA carries the upstream MAC after relaying"
            assert packet[24:] == valid_ra[24:], "an upstream PIO changed in transit"
            assert ipaddress.IPv6Address(source[0]) == ipaddress.IPv6Address(LINKS[relay_name][1])
            assert (socket.IPPROTO_IPV6, socket.IPV6_HOPLIMIT, struct.pack("@i", 255)) in control
        print("PASS IPv6 RA hop limit, source, MAC and PIO forwarding across both LANs")

        send_icmp(lan0, il0, ALL_NODES, valid_ra)
        assert not matching(lan1, type_is(134), 0.2), "RA heard on a LAN was relayed to another LAN"
        print("PASS downstream advertisements do not feed back into the relay")

        send_icmp(wan1, iw1, ALL_NODES, ra(PREFIX, 120, mw1))
        assert matching(lan0, type_is(134)), "second upstream advertisement did not reach LAN"
        def synthetic(packet):
            return len(packet) == 48 and packet[0] == 134 and packet[16:18] == b"\x03\x04" and packet[20:28] == b"\0" * 8
        send_icmp(wan0, iw0, ALL_NODES, ra(PREFIX, 0, mw0))
        assert not matching(lan0, synthetic, 0.25), "synthesized withdrawal ignored a live prefix on the other WAN"
        send_icmp(wan1, iw1, ALL_NODES, ra(PREFIX, 0, mw1))
        assert matching(lan0, synthetic), "the last withdrawal did not notify LAN neighbors"
        assert matching(lan0, synthetic, 2.5), "withdrawal was not repeated while a neighbor used the prefix"
        send_icmp(wan0, iw0, ALL_NODES, valid_ra)
        assert not matching(lan0, synthetic, 1.4), "a renewed prefix did not cancel the withdrawal timer"
        print("PASS multi-WAN prefix withdrawal, repeat, and cancellation after renewal")

        dhcp_roundtrip(target, origin, indices)
        print("PASS DHCPv6 Relay-Forward and routed unicast Relay-Reply")

        seed(WAN_TARGET, "wan0", mw0)
        wait_for(lambda: route(WAN_TARGET, 196), "WAN neighbor did not become an owned host route")
        assert not proxy(WAN_TARGET, "lan1")
        solicit_neighbor(lan1, il1, WAN_TARGET, ml1)
        wait_for(lambda: proxy(WAN_TARGET, "lan1"), "LAN solicitation did not trigger a kernel proxy")
        solicit_neighbor(lan1, il1, WAN_TARGET, ml1)
        assert matching(lan1, lambda packet: len(packet) >= 24 and packet[0] == 136 and packet[8:24] == ipaddress.IPv6Address(WAN_TARGET).packed), "proxy did not send a Neighbor Advertisement"
        print("PASS actual downstream NS triggers proxy NDP and a kernel Neighbor Advertisement")

        dad_target = "2001:db8:10::ab"
        seed(dad_target, "wan0", mw0)
        wait_for(lambda: route(dad_target, 196), "DAD target was not learned on the other interface")
        with namespace(target, origin):
            peer = LINKS["lan1"][0]
            sysctl(peer, "accept_dad").write_text("1\n")
            sysctl(peer, "dad_transmits").write_text("1\n")
            ip("-6", "addr", "add", f"{dad_target}/128", "dev", peer)
            def dad_succeeded():
                address = ip("-6", "addr", "show", "dev", peer, "to", f"{dad_target}/128")
                return dad_target in address and "tentative" not in address and "dadfailed" not in address
            wait_for(dad_succeeded, "relay prevented DAD from completing on the downstream link")
            ip("-6", "addr", "del", f"{dad_target}/128", "dev", peer)
        assert not proxy(dad_target, "lan1"), "DAD installed a proxy entry"
        print("PASS DAD does not create a downstream proxy")

        sysctl("wan0", "proxy_ndp").write_text("0\n")
        ip("-6", "route", "del", f"{LAN_CLIENT}/128", "dev", "lan0", "proto", "196", "metric", "1024")
        wait_for(lambda: route(LAN_CLIENT, 196) and sysctl("wan0", "proxy_ndp").read_text().strip() == "1",
                 "external route removal did not restore the route and proxy setting")
        print("PASS external route flush triggers route and NDP reconciliation")

    unrelated = "2001:db8:20::87"
    orphan = "2001:db8:20::88"
    ip("-6", "route", "add", f"{unrelated}/128", "dev", "lan0", "proto", "static", "metric", "1024")
    ip("-6", "route", "add", f"{orphan}/128", "dev", "lan0", "proto", "196", "metric", "1024")
    ip("-6", "neigh", "add", "proxy", orphan, "dev", "wan0")
    wait_for(lambda: not route(orphan, 196) and not proxy(orphan, "wan0"), "orphan route or proxy was not reaped", 8)
    assert route(unrelated, "static"), "unrelated static route was deleted"
    print("PASS periodic sweep reaps only the owned orphan routes")

    before = ip_ss(relay.proc.pid)
    count = relay.log.read_text().count("Keeping previous configuration")
    config_path.write_text("{")
    relay.proc.send_signal(signal.SIGHUP)
    wait_for(lambda: relay.log.read_text().count("Keeping previous configuration") > count, "invalid SIGHUP reload did not report failure")
    assert ip_ss(relay.proc.pid) == before
    dhcp_roundtrip(target, origin, indices, b"\x12\x34\x58")
    print("PASS malformed SIGHUP leaves the existing sockets and DHCP service active")

    ip("link", "add", "blocked0", "type", "dummy")
    try:
        ip("link", "set", "blocked0", "up")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as blocker:
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"blocked0\0")
            blocker.bind(("::", 547))
            count = relay.log.read_text().count("Keeping previous configuration")
            config["interfaces"]["blocked"] = {"ifname": "blocked0"}
            config_path.write_text(json.dumps(config))
            relay.proc.send_signal(signal.SIGHUP)
            wait_for(lambda: relay.log.read_text().count("Keeping previous configuration") > count,
                     "reload did not report the DHCPv6 bind failure")
            assert ip_ss(relay.proc.pid) == before
            dhcp_roundtrip(target, origin, indices, b"\x12\x34\x60")
            del config["interfaces"]["blocked"]
    finally:
        ip("link", "del", "blocked0")
    print("PASS socket bind failure leaves existing listeners and DHCP traffic active")

    config["interfaces"]["lan0"]["ndproxy_routing"] = False
    config_path.write_text(json.dumps(config))
    relay.proc.send_signal(signal.SIGHUP)
    wait_for(lambda: not route(LAN_CLIENT, 196) and proxy(LAN_CLIENT, "wan0"),
             "disabling host routes did not preserve the neighbor proxy")
    config["interfaces"]["lan0"]["ndproxy_routing"] = True
    config_path.write_text(json.dumps(config))
    relay.proc.send_signal(signal.SIGHUP)
    wait_for(lambda: route(LAN_CLIENT, 196) and proxy(LAN_CLIENT, "wan0"), "host route did not return after reload")
    print("PASS valid SIGHUP toggles host routes while retaining proxying")

    relay.stop()
    assert route(LAN_CLIENT, 196) and proxy(LAN_CLIENT, "wan0")
    assert sysctl("wan0", "proxy_ndp").read_text().strip() == "1"
    relay.start()
    dhcp_roundtrip(target, origin, indices, b"\x12\x34\x59")
    assert route(LAN_CLIENT, 196) and proxy(LAN_CLIENT, "wan0")
    print("PASS restart preserves kernel state and resumes relaying")


def run(command):
    with peers() as (pid, target, origin), tempfile.TemporaryDirectory() as directory:
        Path(directory).chmod(0o755)
        indices = links(pid, target, origin)
        config_path = Path(directory, "config.json")
        log = Path(directory, "relay.log")
        config = {"global": {"log_level": 7, "send_prefix_deprecation_interval_seconds": 1,
                             "stale_client_sweep_interval_seconds": 3},
                  "interfaces": {name: {"ifname": name, "master": name.startswith("wan")} for name in LINKS}}
        config_path.write_text(json.dumps(config))
        seed(LAN_CLIENT, "lan0", indices["lan0"][1])
        relay = Relay(command, config_path, log)
        try:
            relay.start()
            wait_for(lambda: route(LAN_CLIENT, 196) and proxy(LAN_CLIENT, "wan0"), "startup did not mirror an existing neighbor")
            print("PASS startup synchronizes pre-existing neighbor and route state")
            exercise(target, origin, indices, relay, config_path, config)
        except BaseException:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            relay.stop()


if __name__ == "__main__":
    original = os.stat("/proc/self/ns/net").st_ino
    if len(sys.argv) >= 4 and sys.argv[1] == "--inside":
        if original == int(sys.argv[2]):
            sys.exit("Refusing to change the caller's network namespace")
        run(sys.argv[3:])
    elif len(sys.argv) >= 2:
        subprocess.run(["unshare", "--net", "--", sys.executable, __file__, "--inside", str(original), *sys.argv[1:]], check=True)
    else:
        sys.exit(f"usage: {sys.argv[0]} /path/to/ipv6-relay")
