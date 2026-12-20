import argparse
import sys
import time
from scapy.all import sniff
def ts_str(t):
    return time.strftime("%H:%M:%S", time.localtime(t)) + f". {int((t % 1) * 1000):03d}"

class Analyzer:
    def __init__(self, verbose=False, payload_bytes=64):
        self.verbose = verbose
        self.payload_bytes = payload_bytes
        self.count = 0


    def handle(self, pkt):
        self.count += 1
        when = ts_str(float(pkt.time))
        print(f".{self.count:<4} {when} {pkt.summary()}")
        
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
