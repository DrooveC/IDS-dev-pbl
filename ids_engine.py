"""
ids_engine.py - detection engine for the IDS desktop app.

Pipeline:  packets -> flows (connections) -> ML score + rule checks (+ optional
Snort alerts) -> graded alerts (Low / Medium / High / Critical).

Packet source is either live capture (scapy, which uses the Npcap driver that
Wireshark installs) or a built-in traffic simulator for demos.
"""
import os, re, time, random, socket, threading, queue
from collections import deque, defaultdict

# Features the ML model uses. All can be computed from live traffic.
CAT = ["protocol_type", "service", "flag"]
FEATURES = ["duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
            "count", "srv_count", "serror_rate", "same_srv_rate",
            "dst_host_count", "dst_host_srv_count", "dst_host_serror_rate"]

SERVICE_MAP = {80: "http", 8080: "http", 443: "http_443", 21: "ftp", 20: "ftp_data",
               22: "ssh", 23: "telnet", 25: "smtp", 53: "domain_u", 110: "pop_3",
               143: "imap4", 139: "netbios_ssn", 445: "netbios_ssn", 123: "ntp_u"}
SUSPICIOUS_PORTS = {4444: "Metasploit default", 31337: "Back Orifice", 1337: "common backdoor",
                    6667: "IRC (botnet C2)", 5555: "remote-debug/backdoor", 12345: "NetBus"}
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}

DESC = {
    "Port scan": "One host probed many ports on a single target within seconds. This is usually "
                 "reconnaissance (e.g. Nmap) looking for open services before an attack.",
    "SYN flood": "A burst of connection requests (SYN) arrived and were never completed. This "
                 "resembles a denial-of-service attempt to exhaust the target's connection capacity.",
    "ICMP flood": "An unusually high rate of ping (ICMP) packets came from one host. It may be a ping "
                  "flood meant to saturate your connection, or a noisy network scan.",
    "Brute-force attempt": "Many successful connections to a login service (SSH, RDP, FTP, Telnet) from "
                           "one remote host in a short time. Typical of password-guessing attacks.",
    "Suspicious port connection": "Traffic used a port commonly tied to backdoors or remote-control "
                                  "malware. If your device started it, a program on it may be calling out "
                                  "to an attacker's server.",
    "Anomalous connection (ML)": "The ML model found this connection's statistics unlike normal traffic. "
                                 "On its own this is a weak signal (the model is trained on older benchmark "
                                 "data), so treat it as a lead to check, not proof.",
}


def grade_of(score):
    for g, th in (("Critical", 85), ("High", 70), ("Medium", 50), ("Low", 30)):
        if score >= th:
            return g
    return None


def get_local_ips():
    ips = {"127.0.0.1"}
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))          # UDP connect sends nothing; just picks the main interface
        ips.add(s.getsockname()[0]); s.close()
    except Exception:
        pass
    return ips


class Engine:
    def __init__(self, model_path="ids_model.joblib"):
        self.q = queue.Queue()               # events for the GUI: flow / alert / info / error
        self.lock = threading.RLock()
        self.flows, self.cool = {}, {}
        self.recent = deque(maxlen=300)      # finished connections, for count/rate features
        self.starts = defaultdict(deque)     # initiator ip -> (time, dst, dport, flow)
        self.icmp = defaultdict(deque)
        self.local_ips, self.model = set(), None
        try:
            import joblib
            self.model = joblib.load(model_path)
            self.model["clf"].n_jobs = 1
        except Exception as e:
            self.q.put(("info", f"ML model not loaded ({type(e).__name__}) - running rules-only. "
                                f"Run train_model.py first."))

    # ---------- packet input ----------
    def ingest_scapy(self, p):
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP
            if IP not in p:
                return
            d = dict(t=time.time(), src=p[IP].src, dst=p[IP].dst, len=len(p), flags="")
            if TCP in p:
                d.update(proto="tcp", sport=p[TCP].sport, dport=p[TCP].dport, flags=str(p[TCP].flags))
            elif UDP in p:
                d.update(proto="udp", sport=p[UDP].sport, dport=p[UDP].dport)
            elif ICMP in p:
                d.update(proto="icmp", sport=0, dport=0)
            else:
                return
            self.ingest(d)
        except Exception:
            pass

    def ingest(self, p):
        with self.lock:
            t, proto = p["t"], p["proto"]
            if proto == "icmp":
                self.icmp[p["src"]].append(t)
            key = (proto,) + tuple(sorted([(p["src"], p["sport"]), (p["dst"], p["dport"])]))
            f = self.flows.get(key)
            if f is None:
                f = dict(start=t, last=t, proto=proto, src=p["src"], sport=p["sport"], dst=p["dst"],
                         dport=p["dport"], sb=0, db=0, syn=False, synack=False,
                         rst_i=False, rst_r=False, fin=False)
                self.flows[key] = f
                self.starts[p["src"]].append((t, p["dst"], p["dport"], f))
            fwd = p["src"] == f["src"]
            f["last"] = t
            f["sb" if fwd else "db"] += p["len"]
            fl = p.get("flags", "")
            if proto == "tcp":
                if "S" in fl and "A" not in fl and fwd:
                    f["syn"] = True
                elif "S" in fl and "A" in fl and not fwd:
                    f["synack"] = True
                if "R" in fl:
                    f["rst_i" if fwd else "rst_r"] = True
                if "F" in fl:
                    f["fin"] = True

    # ---------- periodic work ----------
    def tick(self):
        with self.lock:
            now = time.time()
            for key, f in list(self.flows.items()):
                closed = f["fin"] or f["rst_i"] or f["rst_r"]
                limit = 2 if closed else (3 if (f["syn"] and not f["synack"]) else 15)
                if now - f["last"] >= limit:
                    self._finalize(key)
            self._rules(now)

    def _finalize(self, key):
        f = self.flows.pop(key)
        flag = self._flag(f)
        svc = "eco_i" if f["proto"] == "icmp" else SERVICE_MAP.get(f["dport"], "other")
        serr = 1 if flag == "S0" else 0
        dst = f["dst"]
        w = [r for r in self.recent if r["dst"] == dst and f["last"] - r["t"] <= 2]
        h = [r for r in self.recent if r["dst"] == dst][-100:]
        count = len(w) + 1
        srv = sum(r["svc"] == svc for r in w) + 1
        feats = dict(duration=f["last"] - f["start"], protocol_type=f["proto"], service=svc, flag=flag,
                     src_bytes=f["sb"], dst_bytes=f["db"], count=count, srv_count=srv,
                     serror_rate=(sum(r["serr"] for r in w) + serr) / count, same_srv_rate=srv / count,
                     dst_host_count=len(h) + 1, dst_host_srv_count=sum(r["svc"] == svc for r in h) + 1,
                     dst_host_serror_rate=(sum(r["serr"] for r in h) + serr) / (len(h) + 1))
        self.recent.append(dict(t=f["last"], dst=dst, svc=svc, serr=serr))

        ml = self._ml(feats)
        port_note = SUSPICIOUS_PORTS.get(f["dport"])
        established = f["synack"] or (f["proto"] == "udp" and f["db"] > 0)
        bonus = (70 if established else 30) if port_note else 0
        score = min(100, ml * 45 + bonus)      # ML alone can only reach "Low": it is a weak signal
        grade = grade_of(score)
        self.q.put(("flow", dict(t=f["last"], dir=self._dir(f["src"]), src=f["src"], sport=f["sport"],
                                 dst=dst, dport=f["dport"], proto=f["proto"], service=svc, sb=f["sb"],
                                 db=f["db"], dur=feats["duration"], flag=flag, ml=ml, score=score,
                                 grade=grade)))
        if grade:
            title = "Suspicious port connection" if port_note else "Anomalous connection (ML)"
            if title.endswith("(ML)") and time.time() - self.cool.get(("win", f["src"]), 0) < 60:
                return                          # already reported as a bigger incident
            detail = (f"{f['src']}:{f['sport']} -> {dst}:{f['dport']} ({svc}), {f['sb']}B out / {f['db']}B in, "
                      f"ML anomaly probability {ml:.0%}" + (f", port linked to: {port_note}" if port_note else ""))
            self._alert(title, score, f["src"], dst, detail, (title, f["src"], f["dport"]))

    @staticmethod
    def _flag(f):
        if f["proto"] != "tcp":
            return "SF"
        if f["syn"] and not f["synack"]:
            return "REJ" if f["rst_r"] else "S0"
        if f["rst_i"]:
            return "RSTO"
        return "RSTR" if f["rst_r"] else "SF"

    def _dir(self, ip):
        return "Outbound" if ip in self.local_ips else ("Inbound" if self.local_ips else "-")

    def _ml(self, feats):
        if not self.model:
            return 0.0
        try:
            import pandas as pd
            m = self.model
            df = pd.DataFrame([feats])[m["features"]]
            df[CAT] = m["enc"].transform(df[CAT])
            return float(m["clf"].predict_proba(df)[0][1])
        except Exception:
            return 0.0

    # ---------- rule-based detection over time windows ----------
    def _rules(self, now):
        for ip, dq in list(self.starts.items()):
            while dq and dq[0][0] < now - 30:
                dq.popleft()
            if not dq:
                del self.starts[ip]
                continue
            by_dst = defaultdict(set)
            for t, dst, dp, f in dq:
                if t >= now - 10:
                    by_dst[dst].add(dp)
            for dst, ports in by_dst.items():
                if len(ports) >= 15:
                    self._alert("Port scan", min(85, 40 + len(ports)), ip, dst,
                                f"{len(ports)} different ports probed within 10 seconds",
                                ("scan", ip, dst), window=True)
            flood, auth = defaultdict(int), defaultdict(int)
            for t, dst, dp, f in dq:
                if t >= now - 5 and f["syn"] and not f["synack"]:
                    flood[(dst, dp)] += 1
                if dp in AUTH_PORTS and f["synack"]:
                    auth[(dst, dp)] += 1
            for (dst, dp), n in flood.items():
                if n >= 100:
                    self._alert("SYN flood", min(95, 70 + n // 10), ip, dst,
                                f"{n} unanswered connection requests to port {dp} in 5 seconds",
                                ("flood", ip, dst), window=True)
            if ip not in self.local_ips:
                for (dst, dp), n in auth.items():
                    if n >= 15:
                        self._alert("Brute-force attempt", min(90, 60 + n), ip, dst,
                                    f"{n} connections to {AUTH_PORTS[dp]} (port {dp}) within 30 seconds",
                                    ("brute", ip, dst), window=True)
        for ip, dq in list(self.icmp.items()):
            while dq and dq[0] < now - 5:
                dq.popleft()
            if len(dq) >= 50:
                self._alert("ICMP flood", min(85, 45 + len(dq) // 2), ip, "this device",
                            f"{len(dq)} ping packets in 5 seconds", ("icmp", ip), window=True)

    def _alert(self, title, score, src, dst, details, key, desc=None, window=False):
        now = time.time()
        g = grade_of(score)
        if not g or now - self.cool.get(key, 0) < 60:
            return
        self.cool[key] = now
        if window:
            self.cool[("win", src)] = now
        self.q.put(("alert", dict(t=now, grade=g, score=int(score), title=title, src=src, dst=dst,
                                  details=details, description=desc or DESC[title])))

    def snort_alert(self, msg, prio, proto, src, dst):
        score = {1: 85, 2: 70, 3: 50}.get(prio, 50)
        with self.lock:
            self._alert("Snort: " + msg, score, src, dst, f"Snort priority {prio}, protocol {proto}",
                        ("snort", msg, src, dst),
                        desc="Snort's signature engine matched a known attack pattern ('" + msg + "'). "
                             "Signature matches are usually reliable; check the hosts involved.")


# ---------- optional Snort integration: tail its 'fast' alert file ----------
SNORT_RE = re.compile(r"\[\*\*\]\s*\[[\d:]+\]\s*(.*?)\s*\[\*\*\].*?\[Priority:\s*(\d)\].*?\{(\w+)\}\s*"
                      r"([\d.]+)(?::\d+)?\s*->\s*([\d.]+)")


def tail_snort(engine, path, stop):
    with open(path, "r", errors="ignore") as fh:
        fh.seek(0, 2)
        while not stop.is_set():
            line = fh.readline()
            if not line:
                stop.wait(1)
                continue
            m = SNORT_RE.search(line)
            if m:
                engine.snort_alert(m.group(1).strip('"'), int(m.group(2)), m.group(3), m.group(4), m.group(5))


# ---------- traffic simulator (for demos / testing without attacks) ----------
def _pkt(t, src, sport, dst, dport, flags="", ln=60, proto="tcp"):
    return dict(t=t, src=src, sport=sport, dst=dst, dport=dport, flags=flags, len=ln, proto=proto)


class Simulator:
    ME = "192.168.1.10"

    def __init__(self, engine):
        self.e, self.force = engine, False
        engine.local_ips.add(self.ME)

    def conn(self, src, dst, dport, ok=True, rst=False, out=500, inn=2000):
        sp, e, n = random.randint(20000, 60000), self.e.ingest, time.time
        e(_pkt(n(), src, sp, dst, dport, "S"))
        if not ok:
            if rst:
                e(_pkt(n(), dst, dport, src, sp, "RA"))
            return
        e(_pkt(n(), dst, dport, src, sp, "SA")); e(_pkt(n(), src, sp, dst, dport, "A"))
        e(_pkt(n(), src, sp, dst, dport, "PA", out)); e(_pkt(n(), dst, dport, src, sp, "PA", inn))
        e(_pkt(n(), src, sp, dst, dport, "FA"))

    def normal(self):
        dst = random.choice(["142.250.77.14", "151.101.1.69", "104.18.32.7", "20.190.151.9", "8.8.8.8"])
        self.conn(self.ME, dst, random.choice([443, 443, 443, 80, 53]),
                  out=random.randint(200, 900), inn=random.randint(500, 40000))

    def scan(self):
        for p in random.sample(range(1, 1024), 30):
            self.conn("203.0.113.50", self.ME, p, ok=False, rst=True); time.sleep(0.03)

    def flood(self):
        for _ in range(160):
            self.e.ingest(_pkt(time.time(), "198.51.100.7", random.randint(1024, 65000), self.ME, 80, "S"))
            time.sleep(0.005)

    def backdoor(self):
        self.conn(self.ME, "198.51.100.99", 4444, out=3000, inn=800)

    def brute(self):
        for _ in range(20):
            self.conn("203.0.113.77", self.ME, 22, out=120, inn=150); time.sleep(0.1)

    def icmp(self):
        for _ in range(70):
            self.e.ingest(_pkt(time.time(), "192.0.2.5", 0, self.ME, 0, "", 84, "icmp")); time.sleep(0.02)

    def run(self, stop):
        nxt = time.time() + 8
        while not stop.is_set():
            self.normal()
            stop.wait(random.uniform(0.2, 0.6))
            if self.force or time.time() >= nxt:
                self.force = False
                random.choice([self.scan, self.flood, self.backdoor, self.brute, self.icmp])()
                nxt = time.time() + random.uniform(20, 30)


# ---------- thread management ----------
class Monitor:
    def __init__(self, engine, snort_path=None):
        self.engine, self.snort_path = engine, snort_path
        self.stop_ev, self.sniffer, self.sim, self.mode = None, None, None, "stopped"

    def start(self, mode):
        self.stop()
        self.stop_ev, self.mode = threading.Event(), mode
        ev = self.stop_ev
        threading.Thread(target=self._ticker, args=(ev,), daemon=True).start()
        if mode == "demo":
            self.sim = Simulator(self.engine)
            threading.Thread(target=self.sim.run, args=(ev,), daemon=True).start()
        else:
            self.engine.local_ips = get_local_ips()
            threading.Thread(target=self._capture, args=(ev,), daemon=True).start()
        if self.snort_path and os.path.exists(self.snort_path):
            threading.Thread(target=tail_snort, args=(self.engine, self.snort_path, ev), daemon=True).start()

    def stop(self):
        if self.stop_ev:
            self.stop_ev.set()
        try:
            if self.sniffer is not None and self.sniffer.running:
                self.sniffer.stop()
        except Exception:
            pass
        self.sniffer, self.sim, self.mode = None, None, "stopped"

    def _ticker(self, ev):
        while not ev.wait(1):
            self.engine.tick()

    def _capture(self, ev):
        q = self.engine.q
        try:
            from scapy.all import AsyncSniffer
        except Exception:
            q.put(("error", "Scapy is not installed.\nRun:  pip install scapy\nand install Wireshark (it includes Npcap)."))
            return
        try:
            self.sniffer = AsyncSniffer(prn=self.engine.ingest_scapy, store=False)
            self.sniffer.start()
            ev.wait(1.5)
            th = getattr(self.sniffer, "thread", None)
            if th is not None and not th.is_alive():
                raise RuntimeError(getattr(self.sniffer, "exception", None) or "capture thread stopped")
        except Exception as ex:
            q.put(("error", f"Could not start live capture: {ex}\n\nInstall Wireshark/Npcap and run this app "
                            f"as Administrator, or use Demo Mode."))
