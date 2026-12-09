"""Cyber Kavach: a small Flask prototype.
1) /api/ask      -> 3-line Hindi verdict (knowledge-base match + keyword rules)
2) /api/evidence -> SHA-256 hash + timestamp, stored in an encrypted vault
"""
import csv, difflib, hashlib, json, os, re
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template, request

try:
    from cryptography.fernet import Fernet
except ImportError:          # app still runs; vault is then stored unencrypted
    Fernet = None

BASE = os.path.dirname(os.path.abspath(__file__))
VAULT_FILE = os.path.join(BASE, "evidence_vault.bin")
KEY_FILE = os.path.join(BASE, "vault.key")   # keep OUT of git; use a secret manager in production
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024

# ---------- knowledge base ----------
def load_kb():
    with open(os.path.join(BASE, "knowledge_base.csv"), encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))
KB = load_kb()

THREAT = r"(send money|pay|rs\.? ?\d|photos?|video|leak|post (it|them)|viral|followers|parents|family|last warning|i know where|find you|kill|rape)"
ABUSE = r"(disgusting|ugly|slut|idiot|nobody wants|delete your account|shut up)"
LINK = r"(https?://|bit\.ly|click here|tinyurl)"

def triage(msg: str):
    text = msg.strip().lower()
    # 1) closest example in the knowledge base
    best, score = None, 0.0
    for row in KB:
        s = difflib.SequenceMatcher(None, text, row["Example message"].lower()).ratio()
        if s > score:
            best, score = row, s
    if best and score >= 0.55:
        return best["Verdict"], f"1) {best['Verdict (Hindi)']}\n2) {best['Why (Hindi)']}\n3) {best['What to do next (Hindi)']}", "kb-match"
    # 2) simple keyword rules
    if re.search(THREAT, text) and re.search(r"(pay|send|rs\.? ?\d|or i will|unless)", text):
        v = "Looks like harassment or a fake"
        return v, ("1) नतीजा: Looks like harassment or a fake (यह ब्लैकमेल जैसा लगता है)\n"
                   "2) क्यों: धमकी के साथ पैसे या फोटो की माँग की जा रही है।\n"
                   "3) अब क्या करें: पैसे न दें, जवाब न दें। स्क्रीनशॉट सेव करें, कुछ डिलीट न करें, 1930 या cybercrime.gov.in पर शिकायत करें।"), "rules"
    if re.search(ABUSE, text):
        return "Looks like harassment or a fake", ("1) नतीजा: Looks like harassment or a fake (यह परेशान करना लगता है)\n"
                   "2) क्यों: इसमें सीधा अपमान है, इसमें आपकी गलती नहीं है।\n"
                   "3) अब क्या करें: स्क्रीनशॉट लें, फिर अकाउंट को रिपोर्ट और ब्लॉक करें।"), "rules"
    if re.search(LINK, text):
        return "Not sure", ("1) नतीजा: Not sure (पक्का नहीं कह सकते)\n"
                   "2) क्यों: अनजान लिंक से धोखा हो सकता है।\n"
                   "3) अब क्या करें: लिंक न खोलें और स्क्रीनशॉट रखें। भेजने वाले से दूसरे तरीके से पूछें।"), "rules"
    return "Not sure", ("1) नतीजा: Not sure (पक्का नहीं कह सकते)\n"
                   "2) क्यों: इस मैसेज से साफ नहीं है कि यह सुरक्षित है या नहीं।\n"
                   "3) अब क्या करें: स्क्रीनशॉट रखें और प्लेटफॉर्म की रिपोर्ट सुविधा, cybercrime.gov.in या 1930 से पूछें।"), "fallback"

# ---------- evidence vault ----------
def _fernet():
    if Fernet is None:
        return None
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "wb") as f:
            f.write(Fernet.generate_key())
    with open(KEY_FILE, "rb") as f:
        return Fernet(f.read())

def read_vault():
    if not os.path.exists(VAULT_FILE):
        return []
    raw = open(VAULT_FILE, "rb").read()
    fer = _fernet()
    return json.loads((fer.decrypt(raw) if fer else raw).decode())

def write_vault(entries):
    raw = json.dumps(entries, ensure_ascii=False).encode()
    fer = _fernet()
    open(VAULT_FILE, "wb").write(fer.encrypt(raw) if fer else raw)

def check_deepfake(data: bytes):
    """Placeholder. Plug in a real deepfake-detection API here and return
    {"manipulated_probability": 0..1, "provider": "..."}."""
    return {"status": "not_configured", "note": "Connect a deepfake detection API in check_deepfake()."}

# ---------- routes ----------
@app.get("/")
def index():
    return render_template("index.html")

@app.post("/api/ask")
def ask():
    msg = (request.get_json(silent=True) or {}).get("message", "")
    if not msg.strip():
        return jsonify(error="Please paste a message."), 400
    verdict, reply, source = triage(msg)
    return jsonify(verdict=verdict, reply=reply + "\n\nआपने सही किया पूछा! 😊", source=source)

@app.post("/api/evidence")
def evidence():
    f = request.files.get("file")
    if not f:
        return jsonify(error="No file uploaded."), 400
    data = f.read()
    entry = {
        "file": f.filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "deepfake_check": check_deepfake(data),
    }
    vault = read_vault()
    vault.append(entry)
    write_vault(vault)          # only the hash and metadata are stored, not the file itself
    return jsonify(entry)

@app.get("/api/vault")
def vault():
    return jsonify(read_vault())

if __name__ == "__main__":
    app.run(debug=True)
