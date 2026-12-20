import time
from scapy.all import sniff
def ts_str(t):
    return time.strftime("%H:%M:%S", time.localtime(t)) + f". {int((t % 1) * 1000):03d}"

class Analyzer:
    def __init__(self):
        self.count = 0


    def handle(self, pkt):
        self.count += 1
        when = ts_str(float(pkt.time))
        print(f".{self.count:<4} {when} {pkt.summary()}")
        


analyzer = Analyzer ()
print("Sniffing.........(Ctrl + c to stop.)")
try:
    sniff(prn=analyzer.handle, count=0, store=False)
except KeyboardInterrupt:
    print("\nStopped")