import socket
import threading
import time
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Bilinen port - servis eşleştirmeleri
# Yaygın olanları ekledim, zamanla genişletilebilir
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    2049: "NFS",
    2181: "Zookeeper",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit",
    5000: "Flask",
    5001: "Flask (Alt)",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6443: "Kubernetes API",
    7001: "WebLogic",
    8000: "HTTP (Dev)",
    8008: "HTTP (Alt)",
    8080: "HTTP (Proxy)",
    8443: "HTTPS (Alt)",
    8888: "Jupyter Notebook",
    9200: "Elasticsearch",
    9300: "Elasticsearch (Cluster)",
    10250: "Kubelet",
    11211: "Memcached",
    27017: "MongoDB",
}

# Risk seviyeleri - kendi deneyimlerime gore ayarladim
# Telnet, SMB ve Metasploit portu her zaman kritik sayilir
RISK_LEVELS = {
    23: "critical",    # Telnet - sifreli degil, direkt kritik
    445: "critical",   # SMB - WannaCry gibi saldirilar hep buradan
    4444: "critical",  # Metasploit reverse shell standart portu
    21: "high",        # FTP - cogu zaman anonim giris acik olur
    135: "high",
    139: "high",
    3389: "high",      # RDP brute-force icin populer hedef
    5900: "high",      # VNC genelde zayif sifre kullaniliyor
    25: "medium",
    110: "medium",
    111: "medium",
    143: "medium",
    161: "medium",     # SNMP - community string tahmin edilebilir
    2049: "medium",    # NFS - yanlis yapilandirilirsa risk
    22: "low",         # SSH - guvenli ama acik oldugu bilinmeli
    53: "low",
    80: "low",
    443: "low",
    8080: "low",
}


def scan_port(host, port, timeout=1.0):
    """Tek bir porta TCP baglantisi deneyerek acik olup olmadigina bakar."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def resolve_host(target):
    """
    Verilen hedefin IP adresini ve hostname'ini cozer.
    Hata durumunda (None, None) doner.
    """
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            hostname = target
        return ip, hostname
    except socket.gaierror:
        return None, None


def get_risk(port):
    """Port icin risk seviyesini dondurur. Bilinmiyorsa 'info' kabul eder."""
    return RISK_LEVELS.get(port, "info")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()

    target = data.get("target", "").strip()
    scan_type = data.get("scan_type", "common")
    timeout = float(data.get("timeout", 1.0))

    if not target:
        return jsonify({"error": "Hedef adres bos olamaz."}), 400

    ip, hostname = resolve_host(target)
    if not ip:
        return jsonify({"error": f"'{target}' adresi cozumlenemedi. IP veya hostname'i kontrol edin."}), 400

    if scan_type == "common":
        ports = list(COMMON_PORTS.keys())
    elif scan_type == "top100":
        ports = list(range(1, 101))
    elif scan_type == "full":
        ports = list(range(1, 1025))
    else:
        ports = list(COMMON_PORTS.keys())

    open_ports = []
    lock = threading.Lock()

    def check_port(port):
        if scan_port(ip, port, timeout):
            entry = {
                "port": port,
                "state": "open",
                "service": COMMON_PORTS.get(port, "Bilinmiyor"),
                "risk": get_risk(port),
            }
            with lock:
                open_ports.append(entry)

    threads = []
    for port in ports:
        t = threading.Thread(target=check_port, args=(port,), daemon=True)
        threads.append(t)
        t.start()

        if len(threads) >= 100:
            for t in threads:
                t.join()
            threads = []

    for t in threads:
        t.join()

    open_ports.sort(key=lambda x: x["port"])

    risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for p in open_ports:
        risk_summary[p["risk"]] = risk_summary.get(p["risk"], 0) + 1

    return jsonify({
        "target": target,
        "ip": ip,
        "hostname": hostname,
        "ports_scanned": len(ports),
        "open_ports": open_ports,
        "risk_summary": risk_summary,
        "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


if __name__ == "__main__":
    # Debug modunu production'da kapatmayi unutma
    app.run(debug=True, host="0.0.0.0", port=5000)
