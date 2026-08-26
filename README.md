# Real-Time Network Intrusion Detection with Drift Monitoring

A network intrusion detection system trained on [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html),
deployed against real, self-captured live network traffic, and backed by an independent
statistical drift-detection layer that catches what the classifier misses.

## Why this project is different

Most classroom NIDS projects stop at reporting test-set accuracy. This one goes further:
after training, the model was tested against **real live traffic** generated with `nmap`.
The classifier — despite scoring 0.99+ precision/recall on held-out test data — completely
failed to recognize the scan as an attack. That real, reproducible finding (a well-known
phenomenon called **domain shift**) is the reason this project has a second, independent
detection layer: statistical drift monitoring that flagged the same traffic the classifier
missed, using nothing but feature statistics.

## Architecture

```
Live Wi-Fi traffic → cicflowmeter (flow feature extraction)
                            ↓
                    FastAPI scoring service ──→ PostgreSQL (predictions + drift metrics)
                            ↓
              Browser dashboard (live status) + logs page (full history)
```

- **Model:** Random Forest (scikit-learn), trained on CIC-IDS2017 — BENIGN, DDoS, Brute
  Force, Infiltration, PortScan
- **Live capture:** `cicflowmeter` for real-time flow feature extraction from a live
  network interface
- **API:** FastAPI, serving scoring, drift-check, and dashboard endpoints
- **Persistence:** PostgreSQL (containerized via Docker Compose)
- **Drift detection:** per-feature z-score comparison against training statistics,
  independent of the classifier's output
- **Dashboard:** plain HTML/CSS/JS, live traffic chart + drift status + combined alert
  banner, plus a separate historical logs page

## Key finding

The classifier labeled a real nmap port scan as **100% BENIGN**, with ~0.98–1.0
confidence — even after being retrained specifically to include PortScan. The drift
detector, looking at the exact same traffic, correctly flagged 4 of 78 features (TCP flag
counts, packet length) as statistically abnormal. The two layers catch different failure
modes by design.

## Running it locally

```bash
# 1. Environment
python -m venv venv
venv\Scripts\activate          # Windows
pip install -r requirements.txt

# 2. Database (Docker)
docker compose up -d
python -m db.init_db

# 3. Train the model (requires CIC-IDS2017 CSVs in data/raw/ — see below)
cd training
python train_model.py --data-dir ../data/raw \
  --labels BENIGN DDoS "Brute Force" Infiltration PortScan \
  --merge-labels "Brute Force=FTP-Patator,SSH-Patator"

# 4. Run the API (as Administrator — required for live packet capture)
cd ../api
uvicorn main:app --reload
```

Then open `http://127.0.0.1:8000/dashboard`.

**Dataset:** download `MachineLearningCSV.zip` from the
[official CIC-IDS2017 source](https://www.unb.ca/cic/datasets/ids-2017.html) and place the
CSVs in `data/raw/`.

**Requires:** Python 3.11+, PostgreSQL (via Docker), Npcap/Wireshark (for live capture on
Windows), Administrator privileges to run the API (packet capture requires elevated
access).

## Project structure

```
├── training/       # model training script
├── models/         # trained model artifacts (not committed)
├── common/         # shared scoring + drift-detection logic
├── capture/        # standalone CLI live-capture tool
├── api/            # FastAPI service, dashboard, logs page
├── db/             # SQLAlchemy models, schema, DB setup
└── docker-compose.yml
```

## Known limitations

- Infiltration detection is unreliable (36 total training samples in the source dataset)
- The domain-shift finding above is a general limitation of the approach, not fully solved
  by drift detection — drift provides an independent signal, not a fix to the classifier
- Only PostgreSQL is containerized; live capture requires raw host network access
  incompatible with Docker Desktop's networking model on Windows, so the API and capture
  run natively

## License

Educational project — CIC-IDS2017 dataset used under its academic license terms.
