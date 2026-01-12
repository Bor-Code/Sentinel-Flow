import sys
import os
import threading
import time
import uvicorn
import socket
import requests
import psutil
import subprocess
import win32evtlog
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean, text, Float
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from pydantic import BaseModel
from datetime import datetime
from scapy.config import conf
from scapy.all import sniff, IP, TCP, UDP, Ether, Raw, ARP, srp, wrpcap

conf.use_pcap = True

user_home = os.path.expanduser("~")
db_path = os.path.join(user_home, "sentinelflow_logs.db")
pcap_path = os.path.join(user_home, "sentinel_capture.pcap")
SQLALCHEMY_DATABASE_URL = f"sqlite:///{db_path}"

engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class PacketLog(Base):
    __tablename__ = "packets"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    src_ip = Column(String, index=True)
    dst_ip = Column(String, index=True)
    protocol = Column(String)
    length = Column(Integer)
    country = Column(String, default="Bilinmiyor")
    flag = Column(String, default="🏳️")
    lat = Column(Float, default=0.0)
    lon = Column(Float, default=0.0)
    is_threat = Column(Boolean, default=False)
    is_scan = Column(Boolean, default=False)
    is_anomaly = Column(Boolean, default=False)
    is_blocked = Column(Boolean, default=False)
    mac_src = Column(String, default="-")
    hostname = Column(String, default="-")
    service = Column(String, default="-")
    process_name = Column(String, default="-")
    payload_hex = Column(String, default="")

try: Base.metadata.create_all(bind=engine)
except: pass

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

ip_cache = {} 
port_process_map = {}
scan_tracker = {}
raw_packet_buffer = []
honeypot_active = False
fim_alert = None 
file_change_count = 0 
last_fim_check = time.time()
BLACKLIST_IPS = ["1.1.1.1", "192.168.1.200"] 
COMMON_PORTS = { 80: "HTTP", 443: "HTTPS", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 3306: "MySQL", 3389: "RDP", 8888: "HONEYPOT" }

class RansomwareHandler(FileSystemEventHandler):
    def on_modified(self, event):
        global file_change_count
        if event.is_directory: return
        file_change_count += 1
        
def monitor_ransomware():
    global file_change_count, last_fim_check, fim_alert
    documents_path = os.path.join(os.path.expanduser("~"), "Documents")
    observer = Observer()
    handler = RansomwareHandler()
    observer.schedule(handler, documents_path, recursive=True)
    observer.start()
    
    while True:
        time.sleep(1)
        if time.time() - last_fim_check > 1:
            if file_change_count > 5: 
                fim_alert = f"KRİTİK: 1 saniyede {file_change_count} dosya değiştirildi! Fidye yazılımı şüphesi!"
            else:
                if fim_alert and "Fidye" in fim_alert: fim_alert = None
            file_change_count = 0
            last_fim_check = time.time()

def get_windows_logs():
    logs = []
    try:
        server = 'localhost'
        log_type = 'System'
        hand = win32evtlog.OpenEventLog(server, log_type)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        total = win32evtlog.GetNumberOfEventLogRecords(hand)
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        for event in events:
            if event.EventType == 1: 
                logs.append({
                    "time": event.TimeGenerated.strftime('%H:%M:%S'),
                    "source": event.SourceName,
                    "event_id": event.EventID,
                    "type": "Error"
                })
            if len(logs) >= 10: break
        win32evtlog.CloseEventLog(hand)
    except: pass
    return logs

def start_honeypot_listener():
    global honeypot_active
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("0.0.0.0", 8888))
        server.listen(5)
        honeypot_active = True
        while True:
            client, addr = server.accept()
            db = SessionLocal()
            p = PacketLog(src_ip=addr[0], dst_ip="LOCALHOST", protocol="TCP", length=0, country="Honeypot Trap", flag="🍯", is_threat=True, service="HONEYPOT TRAP", process_name="INTRUDER")
            db.add(p); db.commit(); db.close()
            client.close()
    except: honeypot_active = False

def get_ip_info(ip):
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127."): return {"country": "Yerel Ağ", "flag": "🏠", "lat": 0.0, "lon": 0.0, "is_threat": False}
    if ip in ip_cache: return ip_cache[ip]
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=1)
        data = response.json()
        if data['status'] == 'success': info = {"country": data.get('country', 'Unknown'), "flag": data.get('countryCode', 'TR'), "lat": data.get('lat', 0.0), "lon": data.get('lon', 0.0), "is_threat": ip in BLACKLIST_IPS}
        else: info = {"country": "Bilinmiyor", "flag": "🏳️", "lat": 0.0, "lon": 0.0, "is_threat": False}
    except: info = {"country": "Hata", "flag": "🏳️", "lat": 0.0, "lon": 0.0, "is_threat": False}
    ip_cache[ip] = info
    return info

def block_ip_windows(ip):
    try:
        subprocess.run(f"netsh advfirewall firewall add rule name=SentinelBlock_{ip}_IN dir=in action=block remoteip={ip}", shell=True)
        subprocess.run(f"netsh advfirewall firewall add rule name=SentinelBlock_{ip}_OUT dir=out action=block remoteip={ip}", shell=True)
        return True
    except: return False

def update_process_map():
    while True:
        try:
            new_map = {}
            for conn in psutil.net_connections(kind='inet'):
                if conn.laddr and conn.pid:
                    try: new_map[conn.laddr.port] = psutil.Process(conn.pid).name()
                    except: pass
            global port_process_map; port_process_map = new_map
        except: pass
        time.sleep(2)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class BlockRequest(BaseModel):
    ip: str

@app.get("/api/lan_scan")
def scan_lan_network():
    devices = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); my_ip = s.getsockname()[0]; s.close()
        base_ip = my_ip.rsplit('.', 1)[0]; ip_range = base_ip + ".0/24"
        arp = ARP(pdst=ip_range)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether/arp
        # Timeout azaltıldı (2s -> 1s) ve retry kaldırıldı ki takılmasın
        result = srp(packet, timeout=1, verbose=0)[0]
        for sent, received in result: devices.append({'ip': received.psrc, 'mac': received.hwsrc})
        if not devices: devices.append({'ip': my_ip, 'mac': 'BU CİHAZ (Tarama Sonucu Boş)'})
        return devices
    except Exception as e: 
        # Hata olsa bile boş liste dön, çökme!
        print(f"LAN Scan Error: {e}")
        return [{"ip": "Tarama Hatası", "mac": str(e)}]

@app.get("/api/export_pcap")
def export_pcap():
    try: wrpcap(pcap_path, raw_packet_buffer); return FileResponse(pcap_path, media_type='application/vnd.tcpdump.pcap', filename="sentinel_capture.pcap")
    except: raise HTTPException(status_code=500, detail="PCAP hatası")

@app.get("/api/virustotal/{ip}")
def check_virustotal(ip: str):
    if ip.startswith("192") or ip.startswith("10") or ip.startswith("127"): return {"score": 0, "verdict": "Yerel IP"}
    return {"score": 5, "verdict": "Riskli (Simulasyon)"}

@app.post("/api/block_ip")
def api_block_ip(req: BlockRequest, db: Session = Depends(get_db)):
    if block_ip_windows(req.ip):
        db.query(PacketLog).filter(PacketLog.src_ip == req.ip).update({"is_blocked": True}); db.commit()
        return {"status": "blocked", "ip": req.ip}
    raise HTTPException(status_code=500, detail="Firewall hatası")

@app.get("/api/system")
def get_system_stats():
    return {"cpu": psutil.cpu_percent(interval=None), "ram": psutil.virtual_memory().percent, "bytes_sent": psutil.net_io_counters().bytes_sent, "bytes_recv": psutil.net_io_counters().bytes_recv, "fim_alert": fim_alert, "win_logs": get_windows_logs()}

@app.get("/api/packets")
def read_packets(limit: int = 5000, db: Session = Depends(get_db)):
    try: return db.query(PacketLog).order_by(PacketLog.id.desc()).limit(limit).all()
    except: return []

@app.delete("/api/clear")
def clear_packets(db: Session = Depends(get_db)):
    try: db.execute(text("DELETE FROM packets")); db.commit(); ip_cache.clear(); global raw_packet_buffer; raw_packet_buffer = []; return {"status": "cleared"}
    except Exception as e: return {"status": "error", "msg": str(e)}

def start_sniffer_thread():
    def process_packet(packet):
        global raw_packet_buffer; raw_packet_buffer.append(packet)
        if len(raw_packet_buffer) > 500: raw_packet_buffer.pop(0)
        if IP in packet:
            try:
                src = packet[IP].src; dst = packet[IP].dst; proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "Other"
                target_port = 0; service_name = "-"; process_name = "-"
                if TCP in packet: target_port = packet[TCP].dport
                elif UDP in packet: target_port = packet[UDP].dport
                if target_port in port_process_map: process_name = port_process_map[target_port]
                elif TCP in packet and packet[TCP].sport in port_process_map: process_name = port_process_map[packet[TCP].sport]
                service_name = COMMON_PORTS.get(target_port, str(target_port))
                mac_src = packet[Ether].src if Ether in packet else "-"
                target_ip = dst if src.startswith("192.168") or src.startswith("10.") else src
                ip_info = get_ip_info(target_ip)
                payload_data = ""
                if Raw in packet: payload_data = packet[Raw].load.hex()[:128]
                is_anomaly = len(packet) > 1400 or ip_info["country"] == "Russia"
                db = SessionLocal()
                p = PacketLog(src_ip=src, dst_ip=dst, protocol=proto, length=len(packet), country=ip_info["country"], flag=ip_info["flag"], lat=ip_info["lat"], lon=ip_info["lon"], is_threat=ip_info["is_threat"], is_anomaly=is_anomaly, mac_src=mac_src, service=service_name, process_name=process_name, payload_hex=payload_data)
                db.add(p); db.commit(); db.close()
            except: pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); local_ip = s.getsockname()[0]; s.close()
        target_iface = conf.iface
        for iface in conf.ifaces.values():
            if iface.ip == local_ip: target_iface = iface; break
        sniff(prn=process_packet, iface=target_iface, store=0)
    except: pass

@app.on_event("startup")
def startup_event():
    threading.Thread(target=start_sniffer_thread, daemon=True).start()
    threading.Thread(target=update_process_map, daemon=True).start()
    threading.Thread(target=start_honeypot_listener, daemon=True).start()
    threading.Thread(target=monitor_ransomware, daemon=True).start()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)