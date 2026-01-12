import threading
import requests
import os
import sys
import socket
from scapy.config import conf
from scapy.all import sniff, IP, TCP, UDP

conf.use_pcap = True

API_URL = "http://127.0.0.1:8000/api/packet"

def get_best_interface():
    """
    Google'ın DNS sunucusuna (8.8.8.8) giden yolu sorar.
    Hangi kartı kullanıyorsa onu seçer. Index numarasıyla uğraşmaz.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        for iface in conf.ifaces.values():
            if iface.ip == local_ip:
                return iface

        return conf.iface
    except:
        return conf.iface

def process_packet(packet):
    if IP in packet:
        try:
            src = packet[IP].src
            dst = packet[IP].dst
            total_len = len(packet)
            
            proto = "Other"
            if TCP in packet: proto = "TCP"
            elif UDP in packet: proto = "UDP"
            
            packet_data = {
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "length": total_len
            }
            
            try:
                requests.post(API_URL, json=packet_data, timeout=0.1)
            except:
                pass 

        except:
            pass

def start_sniffing():
    try:
        target_iface = get_best_interface()
        sniff(prn=process_packet, iface=target_iface, store=0)
        
    except Exception as e:
        pass

if __name__ == "__main__":
    start_sniffing()