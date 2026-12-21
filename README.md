# Packet Analyzer.

>This script is use to analyze the packets. This can also capture live packets. There are different flags for different purposes such as -v for verbose, -c for limit the numbers, -t for limit the timeout etc. You can also attach flags for better results. There was a filter flag "-f" that you can use for filtering the ports. This program need the root permission and a library scapy installed. Both are very important to use this program. 

## Ai Usage.

>Used ai for some methamatics and some errors that exaust me.

### How can you use it.
git must be install on your system

## Demo Vedio.
![Demo Video](Demo.mp4)

## Usage Screenshort.
![Screenshort](Usage.png)

### clone the repo.
```bash
git clone https://github.com/mh5204942-maker/Packet-Analyzer.git
```
### change directory.
```bash
cd Packet-Analyzer
```
### Make the Enviroment.
```bash
python3 -m venv venv
```
### Activate It.
```bash
source venv/bin/activate
```
### Install scapy.
```bash
pip install scapy
```

## Run the Packet analyzer (sudo or root permission is required.)

### Example usage.
```bash
sudo ./venv/bin/python packet_sniffer.py -h
sudo ./venv/bin/python packet_sniffer.py -c 5
sudo ./venv/bin/python packet_sniffer.py -t 5
sudo ./venv/bin/python packet_sniffer.py -f "port 443"
sudo ./venv/bin/python packet_sniffer.py -v
```
## How can you contribute

### clone the repo.
```bash
git clone https://github.com/mh5204942-maker/Packet-Analyzer.git
```
open the PR i would like to Merge your change
