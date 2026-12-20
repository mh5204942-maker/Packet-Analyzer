import argparse
import sys
import time
from scapy.all import sniff
def ts_str(t):
    return time.strftime("%H:%M:%S", time.localtime(t)) + f". {int((t % 1) * 1000):03d}"


KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS/TLS",
    587: "SMTP-submit", 993: "IMAPS", 995: "POP3S", 3306: "MYSQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-alt",
}

HTTP_STARTS = (b"GET ", b"POST ", b"HEAD ", b"DELETE ",
               b"OPTIONS ", b"PATH ", b"HTTP/1.")

IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 58: "ICMPv6"}


def hexdump(data, width=16, max_bytes=64):
    lines = []
    shown = data[:max_bytes]
    for off in range(0, len(shown), width):
        chunk = shown[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"     {off:04x} {hexpart} |{asciipart}|")

    if len(data) > max_bytes:
        lines.append(f"     .. ({len(data) - max_bytes} more bytes)")
    return "\n".join(lines)

def service_name(port):
    return KNOWN_PORTS.get(port)

def app_hint(sport, dport, payload):
    if payload.startswith(HTTP_STARTS):
        return "HTTP"
    if payload[:1] == b"\x16" and payload[1:2] == b"\x03":
        return "TSL handshake"
    if payload[:4] == b"SSH-":
        return "SSH"
    return service_name(dport) or service_name(sport)


class Analyzer:
    def __init__(self, verbose=False, payload_bytes=64):
        from scapy.all import (Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw)
        self.L = dict(Ether=Ether, IP=IP, IPv6=IPv6, TCP=TCP, UDP=UDP,
                      ICMP=ICMP, ARP=ARP, DNS=DNS, Raw=Raw)
        self.verbose = verbose
        self.payload_bytes = payload_bytes
        self.count = 0

    def handle(self, pkt):
        L = self.L
        self.count += 1
        n = self.count
        length = len(pkt)
        when = ts_str(float(pkt.time))
        src = dst = None
        proto = pkt.lastlayer().name
        info = ""
        detail =[]

        if pkt.haslayer(L["Ether"]):
            e = pkt[L["Ether"]]
            detail.append(f"Ethernet : {e.src} -> {e.dst} type=0x{e.type:04x}")

        if pkt.haslayer(L["ARP"]):
            a = pkt[L["ARP"]]
            proto = "ARP"
            src, dst = a.psrc, a.pdst
            if a.op == 1:
                info = f"who has {a.pdst}? tell {a.psrc}"
            else:
                info = f"{a.psrc} is at {a.hwsrc}"
        elif pkt.haslayer(L["IP"]) or pkt.haslayer(L["IPv6"]):
            ip = pkt[L["IP"]] if pkt.haslayer(L["IP"]) else pkt[L["IPv6"]]
            src, dst = ip.src, ip.dst
            if pkt.haslayer(L["IP"]):
                detail.append(f"IPv4    : ttl={ip.ttl} id={ip.id} "
                              f"hdr_len={ip.ihl * 4} total_len={ip.len} proto={ip.proto}")
                proto = IP_PROTOS.get(ip.proto, f"IP/{ip.proto}")
            else:
                detail.append(f"IPv6    : hop_limit={ip.hlim} next_header={ip.nh}")
                proto = IP_PROTOS.get(ip.nh, f"IPv6/{ip.nh}")

            if pkt.haslayer(L["TCP"]):
                t = pkt[L["TCP"]]
                proto = "TCP"
                src, dst = f"{ip.src}:{t.sport}", f"{ip.dst}:{t.dport}"
                info = f"flags={t.flags}"
                detail.append(f"TCP     : seq={t.seq} ack={t.ack} flags={t.flags} "
                              f"window={t.window}")
            elif pkt.haslayer(L["UDP"]):
                u = pkt[L["UDP"]]
                proto = "UDP"
                src, dst = f"{ip.src}:{u.sport}", f"{ip.dst}:{u.dport}"
                detail.append(f"UDP     : len={u.len}")
            elif pkt.haslayer(L["ICMP"]):
                ic = pkt[L["ICMP"]]
                proto = "ICMP"
                kinds = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request",
                         11: "time-exceeded"}
                info = kinds.get(ic.type, f"type={ic.type}")
                detail.append(f"ICMP        : type={ic.type} code={ic.code}")

            if pkt.haslayer(L["DNS"]):
                d = pkt[L["DNS"]]
                proto = "DNS"
                try:
                    qname = d.qd.qname.decode(errors="replace") if d.qd else "?"
                except Exception:
                    qname = "?"
                if d.qr == 0:
                    info = f"query {qname}"
                else:
                    answer = []
                    try:
                        for i in range(d.ancount):
                            rd = d.an[i].rdata
                            answer.append(rd.decode(error="replace")
                                          if isinstance(rd, bytes) else str(rd))

                    except Exception:
                        pass
                    info = f"responce {qname} -> {','.join(answer) or 'no answer'}"
                detail.append(f"DNS     : id={d.id} qr={'responce' if d.qr else 'query'}"
                              f"question={d.qdcount} answer={d.ancount}")

            payload = bytes(pkt[L["Raw"]].load) if pkt.haslayer(L["Raw"]) else b""
            if payload and proto in ("TCP", "UDP"):
                sp = pkt[L["TCP"]].sport if proto == "TCP" else pkt[L["UDP"]].sport
                dp = pkt[L["TCP"]].dport if proto == "TCP" else pkt[L["UDP"]].dport
                hint = app_hint(sp, dp, payload)
                if hint:
                    info = (info + " " if info else "") + f"[{hint}]"

            print(f"#{n:<4} {when} {proto:<6} {src or '?'} -> {dst or '?'} "
                  f"len={length} {info}".rstrip())

            if self.verbose:
                for line in detail:
                    print("     " + line)
                if payload:
                    self._print_payload(payload)
                print()

    def _print_payload(self, payload):
            print(f"        Payload : {len(payload)} bytes")
            if payload.startswith(HTTP_STARTS):
                first = payload.split(b"\r\n", 1)[0].decode(error="replace")
                print(f"    HTTP    : {first}")
            print(hexdump(payload, max_bytes=self.payload_bytes))
        
def scapy_run(args):
    analyzer = Analyzer(verbose=args.verbose, payload_bytes=args.payload_bytes)

    try:
        print(f"sniffing on {args.interface or 'default interface'}"
            f"{' filter=' + repr(args.filter) if args.filter else ''} "
            f"(Ctrl+C to stop)\n")
        sniff(iface=args.interface, filter=args.filter, prn=analyzer.handle,
              count=args.count, timeout=args.timeout, store=False)
    except PermissionError:
        sys.exit("Permission denied: Please run this as root (sudo python3  .............).")
    except KeyboardInterrupt:
        pass
    except OSError as e:
        sys.exit(f"Capture Error: {e}\non Windows, install npcap. ")

def main():
    p = argparse.ArgumentParser(description="Capture and analyze network packets.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="see the header of this file for examples.... ")
    p.add_argument("-i", "--interface", help="network interface (default: default system)")
    p.add_argument("-c", "--count", type=int, default=0, help="Stop after N Packets")
    p.add_argument("-t", "--timeout", type=float, default=None, help="stop after N seconds")
    p.add_argument("-f", "--filter", help='BPF filter, e.g "tcp port 80" (Scapy mode only)')
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show per-layer heder fields and payload hexdump")
    p.add_argument("--payload_bytes", type=int, default=64,
                   help="max payload bytes to hexdump (default 64)")
    p.add_argument("-w", "--write", metavar="FILE", help="save packet to a .pcap (scapy mode)")
    p.add_argument("-r", "--read", metavar="FILE", help="analyzer a .pcap insted of sniffing")
    p.add_argument("--raw", action="store_true",
                   help="use plane socket + struct insted of scapy")
    args = p.parse_args()

    if args.raw and (args.filter or args.write or args.read):
        p.error("--filter, --write and --read need the scapy engine (omit --raw)")

    scapy_run(args)

if __name__== "__main__":
    main()
