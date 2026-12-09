# Cyber Kavach: Flask prototype

Run:
```bash
pip install -r requirements.txt
python app.py        # open http://127.0.0.1:5000
```
- `POST /api/ask` : 3-line Hindi verdict from `knowledge_base.csv` plus keyword rules
- `POST /api/evidence` : SHA-256 + UTC timestamp, saved in an encrypted vault (`evidence_vault.bin`)
- `check_deepfake()` in `app.py` is a placeholder for a real deepfake-detection API.
- Do not commit `vault.key`.
