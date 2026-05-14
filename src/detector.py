"""
IDS Detector — Real-time intrusion detection engine.
Reads Suricata eve.json, applies rule-based + behavioural + ML detection,
logs to PostgreSQL, and sends SMS alerts via Twilio.

Secrets are loaded exclusively from environment variables (use a .env file
with python-dotenv in development; never hardcode credentials).
"""

import os
import re
import sys
import json
import time
import signal
import logging
import numpy as np
import tensorflow as tf
import joblib
import psycopg2
import psycopg2.extras
from datetime import datetime
from collections import defaultdict
from dotenv import load_dotenv
from termcolor import colored
from twilio.rest import Client

# ─── Load .env (no-op in production where env vars are already set) ───────────
load_dotenv()


# ─── CONFIGURATION ────────────────────────────────────────────────────────────
class Config:
    eve_file          = os.getenv('EVE_FILE', '/var/log/suricata/eve.json')
    model_path        = os.getenv('MODEL_PATH', 'ids_model.keras')
    scaler_path       = os.getenv('SCALER_PATH', 'scaler.pkl')
    features_path     = os.getenv('FEATURES_PATH', 'features.pkl')
    threshold         = float(os.getenv('DETECTION_THRESHOLD', '0.25'))
    zero_day_threshold= float(os.getenv('ZERO_DAY_THRESHOLD', '0.5'))
    sms_cooldown_sec  = int(os.getenv('SMS_COOLDOWN_SEC', '300'))   # 5 min per IP

    db = dict(
        host    = os.getenv('DB_HOST', 'localhost'),
        dbname  = os.getenv('DB_NAME', 'ids_db'),
        user    = os.getenv('DB_USER'),
        password= os.getenv('DB_PASS'),
    )

    twilio = dict(
        account_sid = os.getenv('TWILIO_ACCOUNT_SID'),
        auth_token  = os.getenv('TWILIO_AUTH_TOKEN'),
        from_number = os.getenv('TWILIO_FROM_NUMBER'),
        to_number   = os.getenv('TWILIO_TO_NUMBER'),
    )

    rules = {
        'sql_patterns': [
            r'union[\s\+]+select', r'drop[\s\+]+table',
            r'1\s*=\s*1', r'exec[\s\+]*\(', r'--\s*$', r';[\s]*--',
        ],
        'xss_patterns': [
            r'<script>', r'javascript:', r'onerror=',
            r'onload=', r'alert\(', r'document\.',
        ],
        'lfi_patterns': [r'\.\./', r'etc/passwd', r'win\.ini'],
        'zero_day_indicators': [
            r'\.php\?[a-z0-9]+=[a-f0-9]{32}',
            r'\/wp-content\/[a-z0-9]+\/[a-f0-9]{16}\.php',
            r'\x90{10,}', r'\xcc{5,}',
        ],
        'privilege_patterns': [
            r'uid=0\(root\)',
            r'root:\$[0-9a-zA-Z]+:[0-9]+:[0-9]+',
            r'Administrator:.*:500:',
        ],
    }

config = Config()


# ─── BEHAVIOURAL BASELINE (with TTL eviction) ─────────────────────────────────
class BehaviouralBaseline:
    TTL = 300   # seconds — reset IP state after 5 min of silence

    def __init__(self):
        self._data: dict = {}

    def _evict(self):
        now = time.time()
        stale = [ip for ip, v in self._data.items() if now - v['last_seen'] > self.TTL]
        for ip in stale:
            del self._data[ip]

    def update(self, src_ip: str, url: str) -> float:
        self._evict()
        if src_ip not in self._data:
            self._data[src_ip] = {
                'request_count': 0,
                'unique_endpoints': set(),
                'first_seen': time.time(),
                'last_seen': time.time(),
            }
        s = self._data[src_ip]
        s['request_count']    += 1
        s['unique_endpoints'].add(url)
        s['last_seen']         = time.time()

        score = 0.0
        elapsed = s['last_seen'] - s['first_seen'] + 1   # avoid div/0
        rps = s['request_count'] / elapsed

        if rps > 10:                              score += 0.4  # high request rate
        if s['request_count'] > 100:              score += 0.2
        if len(s['unique_endpoints']) > 50:       score += 0.4  # scanning behaviour
        return min(score, 1.0)


# ─── DETECTOR ─────────────────────────────────────────────────────────────────
class IDSDetector:

    def __init__(self):
        self._init_logging()
        self._load_artifacts()
        self._init_db()
        self._init_twilio()
        self.baseline      = BehaviouralBaseline()
        self._sms_last_sent: dict[str, float] = {}   # ip → timestamp

    # ── Setup ──────────────────────────────────────────────────────────────────
    def _init_logging(self):
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s  %(levelname)-8s %(message)s',
            handlers=[
                logging.FileHandler('ids_detection.log'),
                logging.StreamHandler(),
            ],
        )

    def _load_artifacts(self):
        try:
            self.model    = tf.keras.models.load_model(config.model_path)
            self.scaler   = joblib.load(config.scaler_path)
            self.features: list[str] = joblib.load(config.features_path)
            logging.info(colored(f"✅ Model loaded — {len(self.features)} features", 'green'))
        except Exception as e:
            logging.critical(colored(f"❌ Cannot load model artifacts: {e}", 'red'))
            raise

    def _init_db(self):
        self.db_conn = None
        try:
            self.db_conn = psycopg2.connect(**config.db)
            self._create_tables()
            logging.info(colored("✅ PostgreSQL connected", 'green'))
        except Exception as e:
            logging.warning(colored(f"⚠️  DB unavailable — running without persistence: {e}", 'yellow'))

    def _reconnect_db(self):
        """Re-establish a lost DB connection."""
        try:
            if self.db_conn:
                self.db_conn.close()
            self.db_conn = psycopg2.connect(**config.db)
            self._create_tables()
            logging.info("♻️  DB reconnected")
        except Exception as e:
            self.db_conn = None
            logging.warning(f"⚠️  DB reconnect failed: {e}")

    def _init_twilio(self):
        self.twilio = None
        cfg = config.twilio
        if all(cfg.values()):
            try:
                self.twilio = Client(cfg['account_sid'], cfg['auth_token'])
                logging.info(colored("✅ Twilio ready", 'green'))
            except Exception as e:
                logging.warning(colored(f"⚠️  Twilio init failed: {e}", 'yellow'))
        else:
            logging.warning("⚠️  Twilio env vars not set — SMS disabled")

    def _create_tables(self):
        with self.db_conn.cursor() as c:
            c.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id          SERIAL PRIMARY KEY,
                    timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    src_ip      INET,
                    dest_ip     INET,
                    proto       VARCHAR(10),
                    attack_type VARCHAR(40),
                    score       REAL,
                    details     JSONB,
                    is_zero_day BOOLEAN DEFAULT FALSE,
                    mitigated   BOOLEAN DEFAULT FALSE
                )
            """)
            c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip)")
            self.db_conn.commit()

    # ── Detection ──────────────────────────────────────────────────────────────
    def _rule_check(self, event: dict):
        http    = event.get('http', {})
        url     = http.get('url', '').lower()
        payload = event.get('payload', '').lower()
        resp    = http.get('http_response_body_printable', '').lower()

        for p in config.rules['privilege_patterns']:
            if re.search(p, resp):
                return 'privilege_escalation', 1.0, False

        for p in config.rules['zero_day_indicators']:
            if re.search(p, url) or re.search(p, payload):
                return 'zero_day', 1.0, True

        for p in config.rules['sql_patterns']:
            if re.search(p, url) or re.search(p, payload):
                return 'sqli', 1.0, False

        for p in config.rules['xss_patterns']:
            if re.search(p, url) or re.search(p, payload):
                return 'xss', 1.0, False

        for p in config.rules['lfi_patterns']:
            if re.search(p, url):
                return 'lfi', 1.0, False

        return None, 0.0, False

    def _extract_features(self, event: dict):
        """
        Build a feature vector that matches LIVE_EXTRACTABLE_FEATURES in train.py.
        Returns a (1, n_features) numpy array or None on failure.
        """
        try:
            flow  = event.get('flow', {})
            http  = event.get('http', {})
            url   = http.get('url', '')

            # Raw stats available from Suricata flow records
            raw = {
                'Flow Duration':               flow.get('duration', 0),
                'Total Fwd Packets':           flow.get('pkts_toserver', 0),
                'Total Backward Packets':      flow.get('pkts_toclient', 0),
                'Total Length of Fwd Packets': flow.get('bytes_toserver', 0),
                'Total Length of Bwd Packets': flow.get('bytes_toclient', 0),
                'Fwd Packet Length Max':       flow.get('bytes_toserver', 0),
                'Fwd Packet Length Min':       0,
                'Fwd Packet Length Mean':      (
                    flow.get('bytes_toserver', 0) /
                    max(flow.get('pkts_toserver', 1), 1)
                ),
                'Bwd Packet Length Max':       flow.get('bytes_toclient', 0),
                'Bwd Packet Length Min':       0,
                'Bwd Packet Length Mean':      (
                    flow.get('bytes_toclient', 0) /
                    max(flow.get('pkts_toclient', 1), 1)
                ),
                'Flow Bytes/s':                (
                    (flow.get('bytes_toserver', 0) + flow.get('bytes_toclient', 0)) /
                    max(flow.get('duration', 1), 1)
                ),
                'Flow Packets/s':              (
                    (flow.get('pkts_toserver', 0) + flow.get('pkts_toclient', 0)) /
                    max(flow.get('duration', 1), 1)
                ),
                'Flow IAT Mean':               0,
                'Flow IAT Std':                0,
                'Fwd IAT Total':               flow.get('duration', 0),
                'Fwd IAT Mean':                0,
                'Bwd IAT Total':               flow.get('duration', 0),
                'Bwd IAT Mean':                0,
                'Fwd Header Length':           flow.get('bytes_toserver', 0),
                'Bwd Header Length':           flow.get('bytes_toclient', 0),
                'Fwd Packets/s':               (
                    flow.get('pkts_toserver', 0) / max(flow.get('duration', 1), 1)
                ),
                'Bwd Packets/s':               (
                    flow.get('pkts_toclient', 0) / max(flow.get('duration', 1), 1)
                ),
                'Packet Length Mean':          (
                    (flow.get('bytes_toserver', 0) + flow.get('bytes_toclient', 0)) /
                    max(
                        flow.get('pkts_toserver', 0) + flow.get('pkts_toclient', 0), 1
                    )
                ),
                'Packet Length Std':           0,
                'Packet Length Variance':      0,
                'FIN Flag Count':              0,
                'SYN Flag Count':              0,
                'RST Flag Count':              0,
                'PSH Flag Count':              0,
                'ACK Flag Count':              0,
                'URG Flag Count':              0,
                'Average Packet Size':         (
                    (flow.get('bytes_toserver', 0) + flow.get('bytes_toclient', 0)) /
                    max(
                        flow.get('pkts_toserver', 0) + flow.get('pkts_toclient', 0), 1
                    )
                ),
                'Avg Fwd Segment Size':        (
                    flow.get('bytes_toserver', 0) /
                    max(flow.get('pkts_toserver', 1), 1)
                ),
                'Avg Bwd Segment Size':        (
                    flow.get('bytes_toclient', 0) /
                    max(flow.get('pkts_toclient', 1), 1)
                ),
                'Init_Win_bytes_forward':      0,
                'Init_Win_bytes_backward':     0,
                'act_data_pkt_fwd':            flow.get('pkts_toserver', 0),
                'min_seg_size_forward':        0,
            }

            vec = np.array([[raw.get(f, 0) for f in self.features]], dtype=np.float32)
            return vec
        except Exception as e:
            logging.error(f"Feature extraction error: {e}")
            return None

    def analyze(self, event: dict):
        # 1. Rule-based (fast, deterministic)
        attack_type, score, is_zero_day = self._rule_check(event)
        if score == 1.0:
            return attack_type, score, is_zero_day

        # 2. Behavioural
        url      = event.get('http', {}).get('url', '')
        src_ip   = event.get('src_ip', '')
        bscore   = self.baseline.update(src_ip, url)
        if bscore > 0.7:
            return 'behaviour_anomaly', bscore, bscore > 0.9

        # 3. ML model
        features = self._extract_features(event)
        if features is not None:
            ml_score = float(
                self.model.predict(self.scaler.transform(features), verbose=0)[0][0]
            )
            if ml_score > config.threshold:
                is_zd = ml_score > config.zero_day_threshold
                label = 'potential_zero_day' if is_zd else 'ml_anomaly'
                return label, ml_score, is_zd

        return None, 0.0, False

    # ── Alerting ───────────────────────────────────────────────────────────────
    def log_alert(self, event: dict, attack_type: str, score: float, is_zero_day: bool):
        self._print_alert(event, attack_type, score, is_zero_day)
        self._save_to_db(event, attack_type, score, is_zero_day)

        src_ip = event.get('src_ip', '')
        now    = time.time()
        last   = self._sms_last_sent.get(src_ip, 0)
        if (is_zero_day or score > 0.8) and (now - last) > config.sms_cooldown_sec:
            self._send_sms(event, attack_type, score)
            self._sms_last_sent[src_ip] = now

    def _save_to_db(self, event, attack_type, score, is_zero_day):
        if not self.db_conn:
            return
        try:
            with self.db_conn.cursor() as c:
                c.execute("""
                    INSERT INTO alerts
                        (timestamp, src_ip, dest_ip, proto, attack_type, score, details, is_zero_day)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """, (
                    datetime.utcnow(),
                    event.get('src_ip'),
                    event.get('dest_ip'),
                    event.get('proto'),
                    attack_type,
                    score,
                    json.dumps(event),
                    is_zero_day,
                ))
                self.db_conn.commit()
        except psycopg2.OperationalError:
            logging.warning("DB connection lost — attempting reconnect …")
            self._reconnect_db()
        except Exception as e:
            logging.error(f"DB insert error: {e}")

    def _send_sms(self, event, attack_type, score):
        if not self.twilio:
            return
        try:
            url = event.get('http', {}).get('url', 'N/A')[:50]
            self.twilio.messages.create(
                body=(
                    f"🚨 IDS ALERT\n"
                    f"Type : {attack_type}\n"
                    f"Score: {score:.2f}\n"
                    f"From : {event.get('src_ip', '?')}\n"
                    f"To   : {event.get('dest_ip', '?')}\n"
                    f"URL  : {url}"
                ),
                from_=config.twilio['from_number'],
                to=config.twilio['to_number'],
            )
            logging.info("📱 SMS sent")
        except Exception as e:
            logging.error(f"SMS error: {e}")

    def _print_alert(self, event, attack_type, score, is_zero_day):
        color = 'magenta' if is_zero_day else ('red' if score > 0.7 else 'yellow')
        tag   = f"ZERO-DAY: {attack_type}" if is_zero_day else attack_type
        lines = [
            f"  Type  : {tag.upper()}",
            f"  Score : {score:.4f}",
            f"  From  : {event.get('src_ip', '?')}",
            f"  To    : {event.get('dest_ip', '?')}",
            f"  Host  : {event.get('http', {}).get('hostname', 'N/A')}",
            f"  URL   : {event.get('http', {}).get('url', 'N/A')[:60]}",
        ]
        bar = colored("═" * 60, color)
        print(f"\n{bar}")
        print(colored("  🛑  INTRUSION DETECTED", color, attrs=['bold']))
        print("\n".join(lines))
        print(bar)


# ─── MONITORING LOOP ──────────────────────────────────────────────────────────
def start_monitoring():
    detector = IDSDetector()
    logging.info(colored("👁️  Monitoring started …", 'cyan'))

    WATCHED_TYPES = {'http', 'alert', 'dns', 'fileinfo'}

    try:
        with open(config.eve_file, 'r') as f:
            f.seek(0, 2)   # jump to end — only new events
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.05)
                    continue
                try:
                    event = json.loads(line)
                    if event.get('event_type') not in WATCHED_TYPES:
                        continue
                    attack_type, score, is_zero_day = detector.analyze(event)
                    if score > config.threshold:
                        detector.log_alert(event, attack_type, score, is_zero_day)
                except json.JSONDecodeError:
                    continue
                except Exception as e:
                    logging.error(f"Event processing error: {e}")

    except FileNotFoundError:
        logging.critical(f"Eve file not found: {config.eve_file}")
        sys.exit(1)
    except KeyboardInterrupt:
        logging.info(colored("\n🛑 Shutdown requested", 'red'))


def _signal_handler(sig, frame):
    logging.info(colored("\n🛑 Shutdown signal received", 'red'))
    sys.exit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGINT,  _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    start_monitoring()
