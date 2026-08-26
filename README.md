# Real-Time Network Intrusion Detection with Drift Monitoring

A living log of this project — what's built, why it's built that way, what alternatives
were considered and rejected, and what's left. Updated after every step so the reasoning
behind each decision is on record (useful for interviews, and for not forgetting your own
logic six weeks from now).

---

## 1. Project Overview

**Goal:** train a network-traffic classifier on a real, public dataset, then score *real,
self-captured live traffic* against it in real time — not just a static test split — while
monitoring for data drift (live traffic statistically diverging from the training
distribution).

**Final target architecture:**

```
Live traffic → Packet capture → Flow feature extraction → FastAPI (score + log) → PostgreSQL
                                                                ↓
                                                        Drift detection (vs. training stats)
```

**Resume bullet this maps to:**
> Real-Time Network Intrusion Detection with Drift Monitoring — trained on CIC-IDS2017,
> deployed via FastAPI to score live-captured packets, with PostgreSQL logging and
> statistical drift detection to flag deviations from training distribution.

---

## 2. Progress Log

### Step 1 — Environment setup

**What we did:** Created the project structure (`training/`, `capture/`, `api/`, `db/`,
`models/`, `data/raw/`), a Python virtual environment, and a `requirements.txt` covering
every library needed across *all* upcoming steps (not just the current one) — scikit-learn/
XGBoost/joblib for training, scapy/pyshark for capture, fastapi/uvicorn for serving,
sqlalchemy/psycopg2 for logging, evidently for drift detection.

**Why install everything up front instead of step-by-step:** avoids repeatedly stopping
mid-build to `pip install` something new. Small one-time cost (a slightly longer initial
install) for less friction later.

**Also installed:** Wireshark + Npcap (Windows packet-capture driver). Npcap is what
actually lets Scapy/PyShark read live packets on Windows — Wireshark alone can *display*
captured files but can't *capture* live traffic without it.

- Chose **not** to check "Restrict Npcap driver's access to Administrators only" — leaving
  it unchecked means the capture script can run without Administrator privileges every time.
- Chose **not** to install USBPcap or 802.11 raw/monitor mode support — both are for traffic
  categories (USB bus data, Wi-Fi management frames) this project doesn't touch.
- Did check "Install Npcap in WinPcap API-compatible Mode" — Scapy and some PyShark setups
  expect that older interface.

---

### Step 2 — Dataset acquisition and baseline model training

**What we did:** Downloaded the CIC-IDS2017 dataset (`MachineLearningCSV.zip` — the
pre-processed flow-feature version, not raw pcaps) from the official UNB source, and wrote
`training/train_model.py` to load, clean, and train a classifier on it.

**Why CIC-IDS2017 specifically:** it's real captured network traffic (not synthetic), free
and open for academic use, and — critically for this project's "drift monitoring" angle —
attack traffic patterns genuinely go stale over time in the real world, which is what makes
drift detection a meaningful thing to build here rather than a checkbox feature.

**Why `MachineLearningCSV.zip` over `GeneratedLabelledFlows.zip`:** both are valid
flow-labeled versions of the same underlying captures, but `MachineLearningCSV` is the more
commonly used/documented format, reducing the risk of undocumented column differences.

**Dataset download issues hit and fixed:**
- Initially trained on Monday-only data (100% BENIGN) by mistake — the DDoS file hadn't
  actually been downloaded, and OneDrive's cloud-only placeholder files (red X icons)
  briefly created confusion about what was actually present locally. Fixed by explicitly
  downloading `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (there are *two* different
  Friday-afternoon files — DDoS and PortScan — easy to grab the wrong one).

**Why Random Forest for the baseline model, not XGBoost (despite it being in
requirements.txt):** Random Forest needed zero tuning to get clean separation on this data
and is easier to reason about/explain (each tree is a simple decision path) — good for a
first working baseline. XGBoost is still installed and is a reasonable next experiment if
we want to compare models later, but wasn't necessary to get a working v1.

**Label handling decisions:**
- CIC-IDS2017's label strings are inconsistent across files (e.g. `FTP-Patator` and
  `SSH-Patator` are two separate labels, even though your resume bullet just says
  "brute force" as one category). Added a `--merge-labels` CLI option to
  `train_model.py` so `FTP-Patator` + `SSH-Patator` get combined into one `Brute Force`
  class before training, rather than manually editing the CSVs or hardcoding the merge.
- **Why a CLI flag instead of a hardcoded merge in the script:** keeps the script reusable
  if we ever want different merge groupings later, without editing code each time.
- **Infiltration caveat:** the dataset only contains 36 total Infiltration rows (7 in any
  given test split). Any precision/recall number on that class is close to statistical
  noise — a model can't learn a reliable pattern from 36 examples. Rather than quietly
  reporting a misleadingly precise-looking number, added an automatic CAUTION warning in
  the script that fires whenever a class has fewer than 50 total samples. This is a real,
  legitimate limitation of the public dataset, not a bug in the pipeline — worth stating
  plainly in an interview rather than hiding it.
  - **Alternative considered:** drop Infiltration entirely to keep the resume scope to just
    DDoS + Brute Force, which are both cleanly learnable. **Decision so far:** kept it in,
    with the caveat surfaced automatically, since discussing a class-imbalance limitation
    openly is a more senior signal than only ever showing clean numbers.

**Current model:** trained on BENIGN / DDoS / Brute Force / Infiltration, saved as
`models/model.joblib`, with `label_encoder.joblib`, `feature_names.joblib` (the 78 numeric
CICFlowMeter-style features, in order), and `reference_stats.joblib` (per-feature training
distribution stats — saved now specifically so the drift-detection step doesn't need to
reload or reprocess the training data later).

**Result:** near-perfect precision/recall on BENIGN, DDoS, and Brute Force. This is a real
result, not overfitting — these attack types produce flow-level statistics (packet rate,
flow duration, etc.) that are genuinely extreme outliers versus benign traffic in this
dataset, so they're easy to separate. Worth being able to explain *why* the accuracy is so
high rather than just reporting the number.

---

### Step 3 — Live packet capture & feature extraction (in progress)

**What we're deciding:** how to turn raw captured packets into the same 78 CICFlowMeter-
style features the model expects.

**Options considered:**
1. **Hand-roll flow aggregation in Scapy** — group packets into flows by 5-tuple, compute
   duration/packet/byte/IAT/flag statistics ourselves.
   - Pro: fully understood, 100% under our control, nothing to explain that we didn't write.
   - Con: 78 features is a lot of surface area to get subtly wrong (e.g. IAT calculations,
     flag-count edge cases), and bugs here would silently produce wrong feature values fed
     straight into a model that has no way to know the input is malformed.
2. **Use the `cicflowmeter` Python package** (a maintained port of the original Java
   CICFlowMeter tool used to generate this dataset in the first place) to do flow
   aggregation and feature computation, and wire our model on top of its output.
   - Pro: output feature set is aligned with the actual tool used to build CIC-IDS2017,
     which meaningfully de-risks the "does live data actually match training features"
     question — the single riskiest part of this whole project.
   - Con: less "we built everything ourselves" for interview purposes, and depending on
     the package's exact output column names/order, we may still need a thin adapter layer
     to match `feature_names.joblib` exactly.

**Decision:** going with `cicflowmeter` (option 2). Correctness of the feature pipeline
matters more here than doing 100% of the aggregation math by hand — a wrong hand-rolled
IAT calculation would silently degrade every prediction downstream with no error message,
which is a worse failure mode than depending on a well-established library. We'll still
write and own the adapter/glue code (matching its output to our model's expected feature
order, handling live vs. batch mode, wiring it into FastAPI) — so there's still real
engineering here to explain, just not flow-statistics-from-scratch.

**Which specific package:** there are several similarly-named forks on PyPI (`cicflowmeter`,
`pyflowmeter`, various GitHub-only forks). Checked which is actively released rather than
just cloned-and-abandoned: `cicflowmeter` (by hieulw, PyPI) has a healthy release cadence
(new versions within the last few months) versus other forks that are explicitly marked
as one-off customizations. Went with that one. Note its own docs say "not actively
maintained by me" — meaning bugs are possible and worth watching for, but it's still the
most current option available.

**What we built:**
- `capture/list_interfaces.py` — lists available network interfaces (via Scapy), since
  cicflowmeter needs an exact interface name/identifier to capture on, and these are
  often unintuitive strings (especially on Windows).
- `capture/live_score.py` — runs `cicflowmeter` as a subprocess in live-capture CSV mode,
  then polls its output CSV for newly completed flows and scores each one against
  `models/model.joblib` in real time, printing predictions to the console as traffic
  happens (source IP → destination IP → predicted label → confidence, flagged if not
  BENIGN).

**Column-matching problem, and how we handled it:** cicflowmeter's live output column
names aren't guaranteed to exactly match CIC-IDS2017's original CSV headers character-for-
character (spacing/underscore/casing differences are common between tools built years
apart). Rather than hardcoding an exact mapping that could silently break, `live_score.py`
normalizes both sets of column names (lowercase, strip spaces/underscores) before matching,
and explicitly warns (once, not spammed per-row) if any expected feature can't be found —
filling missing ones with 0 rather than crashing. This is a known rough edge to revisit:
if many features come up missing when this actually runs against live traffic, the
column-name assumptions will need adjusting based on cicflowmeter's real output, which we
won't know for certain until it's run once in practice.

**Why poll a CSV file instead of consuming cicflowmeter's output as a live Python stream:**
cicflowmeter is a CLI tool, not a Python library we can import cleanly for this version, so
subprocess + file-polling is the pragmatic integration point for now. This gets replaced in
Step 5 anyway once flows are scored via FastAPI directly (cicflowmeter also supports a
"-u" mode that POSTs each flow as JSON to a URL, which is a natural fit for pointing
straight at a FastAPI endpoint instead of writing to CSV at all) — noted here as the
likely direction for that step rather than building it prematurely now.

**Known limitation to validate on first real run:** we have not yet run this against real
traffic to confirm cicflowmeter's exact column names, or that the model's predictions on
its output are meaningful (versus just "the pipeline runs without crashing"). That's the
next thing to test.

**What actually happened on first real run:**

1. **A genuine bug in the `cicflowmeter` package itself** (not our code) surfaced first:
   its CLI's `main()` calls `create_sniffer(...)` with the wrong number of positional
   arguments — `args.input_directory` is missing from the call, so every argument after it
   shifts by one slot, and `args.verbose` (a boolean) ends up passed into the function's
   `fields` parameter, which then crashes trying to call `.split(",")` on a bool. Confirmed
   this by reading the installed package's actual source and tracing the exact call vs. the
   function signature. **Fixed by directly patching the installed package** (added the
   missing `args.input_directory` argument to the `create_sniffer(...)` call in
   `sniffer.py`) rather than switching tools or hand-rolling capture — the rest of the
   package's logic looked sound, so patching the one broken call site was lower-risk than
   a bigger rewrite.
   - This is worth remembering as a real "debugged a third-party tool's source" story for
     interviews: found it by reading a traceback, cross-referencing the function signature
     against the call site, and identifying a missing argument — not guesswork.

2. **Interface capture required Administrator privileges on Windows** — without it, Scapy
   either fails to resolve the interface or silently captures nothing. No code fix needed,
   just a process note (documented above in Step 1, reinforced here).

3. **The real column-mismatch problem:** once capture was working, the model ran and
   printed predictions — but a WARNING fired showing 52 of 78 expected features were
   missing and being filled with 0. Comparing `feature_names.joblib` against a real
   `live_flows.csv` header confirmed the cause: cicflowmeter outputs `snake_case` column
   names (`tot_fwd_pkts`, `flow_byts_s`, `fwd_iat_tot`) while the model was trained on
   CIC-IDS2017's original `Title Case With Spaces` names (`Total Fwd Packets`,
   `Flow Bytes/s`, `Fwd IAT Total`). The loose auto-normalize matching originally in
   `live_score.py` wasn't catching all of these correctly.
   - **Fix:** replaced the loose matching with an explicit `FEATURE_MAP` dictionary in
     `live_score.py`, built by directly comparing the model's 78 expected feature names
     against a real captured `live_flows.csv` header (not guessed from documentation).
     Verified programmatically that all 78 model features now resolve to a real column in
     cicflowmeter's actual output — zero gaps. The old normalize-based matching is kept
     only as a fallback for any feature name not yet in the explicit map, in case future
     traffic surfaces an edge case (e.g. a column that behaves differently or is absent
     under certain flow conditions).
   - Also fixed a secondary cosmetic issue while in there: predictions were being made on
     a bare Python list, which triggered a repeated sklearn `UserWarning: X does not have
     valid feature names`. Switched to building a proper single-row `pandas.DataFrame`
     with the real feature names before calling `.predict()` — same result, no warning
     spam, and arguably more correct practice regardless.

**Status:** Confirmed working end-to-end on real traffic. Re-ran after the `FEATURE_MAP`
fix — zero `WARNING` lines (all 78 features resolved correctly) and zero sklearn
`UserWarning` spam. Live predictions on real browsing traffic came back BENIGN with 0.98–
0.99 confidence, which is the expected, correct result for ordinary traffic — a good sign
the pipeline is behaving sensibly rather than just running without crashing. **Step 3 is
complete.**

---

## 3. Current Repo State

Project is version-controlled on GitHub as of this step. `.gitignore` excludes the large
CIC-IDS2017 CSVs, the virtual environment, generated model artifacts, and live capture
output — none of which belong in source control (too large, regenerable, or
machine-specific).

```
nids-project/
├── data/raw/                  # CIC-IDS2017 CSVs (not committed — see README setup steps)
├── training/
│   └── train_model.py         # done — trains + saves model, label encoder, feature list, reference stats
├── models/                    # done — model.joblib, label_encoder.joblib, feature_names.joblib, reference_stats.joblib
├── common/
│   ├── scoring.py              # done — shared FEATURE_MAP + scoring logic, used by both capture/ and api/
│   └── drift.py                # done — z-score drift detection logic, unit-tested
├── capture/
│   ├── list_interfaces.py     # done — lists network interfaces for --interface
│   └── live_score.py          # done, verified on real traffic — standalone CLI capture + scoring
├── api/
│   └── main.py                # done — FastAPI service; persists predictions + features to PostgreSQL, drift endpoints added
├── db/
│   ├── schema.sql              # done — reference SQL (tables also created via SQLAlchemy)
│   ├── database.py             # done — SQLAlchemy engine/session setup
│   ├── models.py                # done — Prediction and DriftMetric ORM models
│   └── init_db.py               # done — run once to create tables
└── requirements.txt
```

## 4. Known Limitations (worth stating upfront, not hiding)

- Infiltration detection is unreliable due to severe class imbalance in the source dataset
  (36 total samples). This is a dataset limitation, not a pipeline bug.
- The model's near-perfect accuracy reflects genuinely easy separability of these specific
  attack types in this dataset, not a claim that intrusion detection in general is this easy.
- Live traffic captured for demo purposes will very likely be near-100% benign (your own
  browsing) unless attacks are deliberately simulated (e.g. controlled nmap scans against
  your own machine) — worth planning that into the eventual demo.
- The installed `cicflowmeter` package required a manual source patch (a missing
  positional argument in its CLI's `main()` function) to run at all on this machine. This
  patch lives only in the local Python environment's site-packages, not in this repo —
  worth remembering if the environment is ever rebuilt fresh (`pip install cicflowmeter`
  will restore the original, broken call site).
- Live-scored traffic so far has only been ordinary benign browsing — through both the
  standalone script (Step 3) and now the API (Step 4/5). The pipeline has not yet been
  tested against deliberately generated attack-like traffic (e.g. a controlled nmap scan
  against your own machine) to confirm it correctly flags something as non-BENIGN in a live
  setting, as opposed to only ever having been validated on the static test split.
- **Core finding, confirmed twice:** the model — even after retraining specifically to
  include PortScan at 0.99 precision / 1.00 recall on held-out test data — completely
  failed to detect a real live nmap port scan (100% classified as BENIGN). This is domain
  shift: CIC-IDS2017's lab-generated attack traffic doesn't statistically match real-world
  attack traffic generated by different tools under different conditions. This is the
  project's strongest and most legitimate finding, not a flaw to hide — it's exactly why
  the drift-detection layer (Step 7) matters, independent of classifier accuracy.

## 5. Next Steps

- Run the drift check for real against live traffic (including a fresh nmap scan) and see
  whether it flags what the classifier missed
- Docker Compose to tie it all together

---

### Step 7 — Drift detection

**The motivation, concretely:** the attack-simulation test above showed the classifier
confidently mislabeling a real port scan as BENIGN, even after being retrained
specifically on PortScan. Drift detection is built to catch exactly this class of failure —
it doesn't ask "is this an attack," it asks "does this traffic look statistically like what
the model was trained on," which is a question the model's own confidence score cannot
answer for you.

**Approach chosen, and why not a full two-sample test or the already-installed Evidently AI
library:** a rigorous method like a Kolmogorov-Smirnov test (or Evidently's built-in drift
reports) needs access to actual raw training samples to compare against — not just summary
statistics. Step 2 only saved aggregate stats (`reference_stats.joblib`, i.e.
`X_train.describe()`: mean/std/min/max/percentiles per feature), not a stored raw sample,
to keep model artifacts small. Re-deriving and shipping a raw reference sample now would
mean re-touching the training pipeline for a real but incremental accuracy gain over a
simpler method available today.

**What was built instead — a standardized mean-deviation (z-score) check:** for a batch of
recent live flows, compute each feature's live mean, then measure how many training
standard deviations away that live mean is from the training mean:
`z = |live_mean − train_mean| / train_std`. A feature is flagged as drifted if
`z > 3.0` (a common, explainable default — similar in spirit to a basic control-chart
threshold). This is a real, legitimate, widely-used lightweight drift signal — but it's
worth being precise about its limits rather than overselling it: it only catches a shift in
the *average*, not a change in the shape/spread of a distribution that happens to keep the
same mean. That's a genuine limitation, and if asked "why not KS/PSI," that's the honest
answer, plus what it would take to upgrade (store a raw reference sample at training time).

**Schema change required:** added a `features` JSON column to the `predictions` table
(`db/models.py`) storing each flow's full 78-value feature dict — needed because drift
detection has to look at actual live feature values, not just the label/confidence that
was being stored before. Nullable, so it doesn't break on old rows saved before this
column existed.

**New module (`common/drift.py`):** `compute_drift(reference_stats, live_features,
feature_names)` — pure function, no I/O, easy to unit-test in isolation (verified with
synthetic normal-vs-drifted data before touching the API: a batch matching the training
mean correctly returns `is_drifted: False` across the board, while a batch with clearly
divergent values correctly flips to `True` once the z-score exceeds 3.0, and stays `False`
right at the threshold — confirms the boundary condition behaves as intended, not just the
obviously-true/obviously-false cases).

**New API endpoints (`api/main.py`):**
- `POST /drift/check {lookback: N}` — pulls the last N predictions' stored feature values,
  runs `compute_drift` against `reference_stats.joblib`, writes one row per feature into
  `drift_metrics`, and returns a summary (how many of the N flows were checked, how many
  features drifted, and which ones).
- `GET /drift/recent` — returns recent drift-check results from the database.

**Verified so far:** all new/changed files compile and import cleanly, all routes register
correctly under FastAPI (`/drift/check`, `/drift/recent` alongside the existing ones), the
new `features` column registers correctly on the `Prediction` model, and `compute_drift`
was unit-tested against synthetic data confirming both the "no drift" and "genuine drift"
cases behave correctly. **Not yet verified:** an actual live run — this needs a fresh
`python -m db.init_db` (or manual `ALTER TABLE`) to add the new column to the real database,
then a real capture session and drift check to see if it flags the same nmap scan traffic
the classifier missed.

---

### Attack simulation test — real finding, not yet a "step" but important enough to log now

**What we did:** ran `nmap -sT -T4 -p 1-200 192.168.1.1` (a full TCP connect scan against
the home router) while the API's capture was running, to test whether the live pipeline
would flag genuinely attack-like traffic as non-BENIGN — something never actually tested
before this point despite every other part of the pipeline being verified.

**First attempt failed for a boring reason, not a pipeline bug:** capture wasn't actually
running when nmap was first run — `GET /capture/status` confirmed `"running": false"`,
because the API had been restarted since the last `/capture/start` call and that state
doesn't persist across restarts (only the *data* persists, per Step 6 — the capture
thread itself is in-memory state, by design, since it corresponds to a live OS-level
subprocess that can't meaningfully be "resumed" from a database row anyway). Lesson:
always check `/capture/status` before trusting a test that produced no new data.

**Second attempt (`-sS` SYN scan) produced no matching flow data either** — likely because
half-open SYN-scan connections don't cleanly close, and cicflowmeter's flow-completion
timeout hadn't been given long enough to flush them within our ~90 second wait.

**Third attempt succeeded at actually capturing the scan**, after switching to `-sT` (a full
TCP connect scan, which cleanly opens and closes each connection instead of leaving
half-open SYNs) and waiting several minutes instead of ~90 seconds. The result was
unambiguous: **200+ flows, `192.168.1.5 → 192.168.1.1`, all with an identical timestamp**
(cicflowmeter batch-flushing everything right as the scan completed) — clearly
identifiable as the nmap traffic, successfully captured, fed through the pipeline, and
scored.

**The actual finding — and it's an honest, useful one, not a success story:** every single
one of those 200+ scan-generated flows was classified as **BENIGN, with confidence at or
extremely close to 1.0.** The model did not flag the scan as anomalous at all.

**Why this happened, and why it's not a bug:** the model was trained on BENIGN / DDoS /
Brute Force / Infiltration only — the PortScan-labeled CIC-IDS2017 file was deliberately
excluded back in Step 2 (it wasn't one of the three attack types the resume bullet
targeted). A classifier can only recognize patterns present in its training labels; it has
no built-in general-purpose "this looks unusual" sense. Port-scan flow statistics
(many short-lived connections, low byte counts, similar timing) apparently fall close
enough to how the model's decision boundaries interpret "normal" traffic that it produces
a confidently wrong prediction rather than a hesitant one — worth being very clear about
in an interview: **this is not the model saying "I don't know," it's the model saying "I'm
sure this is fine" about something it's actually never been trained to judge.**

**Why this matters for the project's story, not just as a caveat:** this result is
actually a stronger justification for the drift-monitoring half of the project than a
clean detection would have been. A supervised classifier's confidence score cannot be
trusted to reveal when it's operating outside its training distribution — that's
precisely the blind spot statistical drift detection (Step 7, comparing live feature
distributions against `reference_stats.joblib`) is meant to catch, independent of whether
the classifier's label output is correct. Even though the model called this traffic
BENIGN, its underlying feature values (extremely short flow durations, minimal packet
counts, high connection frequency to one host) are very likely statistically distinguishable
from the BENIGN traffic the model was trained on — which is exactly the kind of divergence
drift detection should surface, even without ground-truth attack labels.

**Two honest options going forward, worth deciding rather than glossing over:**
1. Retrain including the PortScan class (straightforward — the CSV is already downloaded)
   so the model can actually recognize this attack type by name.
2. Leave the model's scope as-is, and lean into this finding as the explicit motivation for
   Step 7 — "the classifier alone missed this; here's the drift-detection layer that would
   have caught it anyway" is a genuinely more sophisticated project narrative than a model
   that happens to classify everything correctly.

**Decision: retrained with PortScan added.** Re-ran `train_model.py` with `PortScan` added
to `--labels` (the CSV was already downloaded from Step 2, just previously excluded).
Result on the held-out test split: **PortScan — 0.99 precision, 1.00 recall** — cleanly
separable from BENIGN, same pattern as DDoS and Brute Force. All other classes stayed
exactly as strong as before (BENIGN, Brute Force, DDoS all still 1.00); Infiltration's
known 36-sample unreliability is unchanged (the CAUTION warning fired again automatically,
exactly as designed). Also confirmed directly with the user: the model is a
**RandomForestClassifier**, not XGBoost — `xgboost` sits unused in `requirements.txt` as a
possible future comparison, never actually imported into the training script. Worth having
this exactly right, since "what algorithm did you use" is an obvious interview question.

**Retest result — and this is the most important finding in the project so far:** re-ran
the exact same `nmap -sT -T4 -p 1-200 192.168.1.1` scan against the retrained 5-class model
(now including PortScan at 0.99 precision / 1.00 recall on the held-out test split).
**Result: still 100% BENIGN — zero PortScan detections** (57 new flows added, total 1,378,
`by_label: {"BENIGN": 1378}`). A model that scored near-perfectly on PortScan during
testing still completely missed a real live port scan.

**This is not a bug — it's a real, well-documented phenomenon called domain shift /
dataset bias, and this project has now independently reproduced it empirically.**
CIC-IDS2017's PortScan samples were generated in a specific lab testbed: a particular
scanning tool, against specific victim VMs, with a particular timing profile and network
topology. The model learned to recognize *that dataset's specific statistical rendering*
of a port scan (particular flow durations, packet counts, inter-arrival timings) — not the
general concept of "port scanning." A real nmap scan run with different timing (`-T4`)
against a different kind of target (a home router mostly returning `filtered`/`closed`
responses, not a lab VM with open services) produces different flow-level statistics even
though both are conceptually the same attack type. The model isn't uncertain about this —
it's confidently wrong, exactly like the original BENIGN-only test before PortScan was
added to training. This is a known, frequently-cited limitation of CIC-IDS2017-trained
models in security ML research: strong benchmark performance on the dataset does not
reliably transfer to real-world traffic outside the lab conditions it was captured under.

**Why this strengthens the project rather than undermining it:** this is the clearest
possible justification for the drift-monitoring half of the resume bullet. The classifier's
confidence score gave zero warning that anything was unusual — it was wrong *and*
confident, which is strictly worse than being uncertain. Drift detection doesn't depend on
the classifier's label being correct; it only needs the live traffic's feature
*distribution* (flow duration, packet timing, etc.) to diverge from the training
distribution stored in `reference_stats.joblib` — which a real scan against a real router,
running under different tooling and timing than the lab-generated training data, plausibly
does regardless of what label the classifier assigns. Step 7 is now motivated by direct,
reproduced evidence rather than a hypothetical.

**Decision:** documenting this as a core, load-bearing finding of the project rather than
retraining further to chase this specific scan configuration — doing so would mean tuning
the model to one test scenario rather than addressing the actual generalization problem,
which is a dataset/domain limitation no amount of local retraining fully solves. The honest
and technically correct next move is Step 7: build the drift-detection layer that catches
what the classifier's confidence score cannot.

---

### Step 6 — PostgreSQL persistence

**What we did:** installed PostgreSQL locally, created a dedicated `nids_db` database and
`nids_user` (rather than using the `postgres` superuser directly — standard practice, keeps
the app's database permissions scoped to just what it needs). Built two tables:
- `predictions` — one row per scored flow (timestamp, src/dst IP, label, confidence)
- `drift_metrics` — one row per (feature, statistic) drift measurement, ready for Step 7

**Why SQLAlchemy ORM models instead of raw SQL in the app code:** `db/schema.sql` exists as
a readable reference, but the tables are actually created via SQLAlchemy
(`db/models.py` + `db/init_db.py`). This means the API code works with Python objects
(`Prediction(...)`) instead of hand-written SQL strings scattered through `api/main.py` —
less error-prone, and if a column ever needs to change, it changes in one place
(`models.py`) rather than in every raw query that touches that table.

**Why a separate `db/database.py` for the engine/session setup:** keeps the database
connection configuration (URL, engine creation) in exactly one place. `api/main.py` and any
future script (e.g. the Step 7 drift-detection job) both import `SessionLocal` from here
rather than each creating their own engine — one source of truth for "how do we connect."

**Connection configuration:** uses a `NIDS_DATABASE_URL` environment variable if set,
otherwise falls back to a sensible local default matching the setup instructions below.
This means the same code works locally now and can point at a different database later
(e.g. inside Docker Compose in Step 8) just by changing an environment variable — no code
changes needed.

**Refactor to `api/main.py`:** replaced the in-memory `deque` from Step 4/5 with real
writes: each scored flow becomes a `Prediction` row, committed to PostgreSQL inside the
background capture thread. `/predictions/recent` and `/predictions/summary` now query the
database directly instead of reading from memory. Notably, **the API's external shape
(endpoint paths, response format) didn't need to change at all** — exactly the outcome the
Step 4/5 in-memory placeholder was designed to enable.

**Added a startup safety check:** the FastAPI `startup` event now runs a trivial
`SELECT 1` against the database and prints a clear warning if it fails (wrong credentials,
PostgreSQL not running, tables not created yet) — rather than the failure only surfacing
confusingly later, the first time a flow tries to save.

**Setup steps required on your machine** (not just code): install PostgreSQL, create the
`nids_db` database and `nids_user` login, then run `python -m db.init_db` once from the
project root to actually create the `predictions` and `drift_metrics` tables before
starting the API.

**Bug found and fixed after the PortScan retrain (logged here, added to the project after
Step 6, since it surfaced when restarting the API to load the retrained model):**
`_capture_loop` tried to `os.remove()` the shared `live_flows.csv` at the start of every
capture session (to guarantee a clean row count), but a `cicflowmeter` subprocess from a
*previous* session had been orphaned (Ctrl+C-ing `uvicorn` doesn't reliably kill child
subprocesses on Windows) and was still holding a lock on that file, causing
`PermissionError: [WinError 32]` and silently crashing the capture thread on every
subsequent `/capture/start` call. **Fixed properly, not just patched around:** rather than
deleting/reusing one shared filename (which is what created the possibility of a collision
at all), each capture session now writes to a uniquely timestamped file
(`live_flows_<unix_timestamp>.csv`). This removes the failure mode entirely rather than
just handling it better — there's nothing to delete, so an orphaned old process can never
block a new session from starting.

**Status:** Verified for real, including the specific thing that actually matters about a
database (persistence, not just "writes succeed"). Sequence run:
1. Hit a genuine PostgreSQL 15+ behavior change during setup: newer PostgreSQL versions no
   longer grant regular users automatic `CREATE TABLE` rights on the `public` schema by
   default (only the database owner gets that automatically now). `python -m db.init_db`
   failed with `permission denied for schema public` until `GRANT ALL PRIVILEGES ON SCHEMA
   public TO nids_user;` was run as the superuser. Not a bug in our code — a real, common
   PostgreSQL gotcha worth knowing about.
2. Hit a real bug in the startup health-check code: `db.execute("SELECT 1")` used a bare
   string, which SQLAlchemy 1.x allowed but **SQLAlchemy 2.0 rejects** — raw SQL now must be
   wrapped in `text()` explicitly (a deliberate safety change in the library, not a
   regression). Fixed by importing `text` from `sqlalchemy` and wrapping the query:
   `db.execute(text("SELECT 1"))`.
3. With both fixed, ran the real persistence test: started the API, called
   `POST /capture/start`, browsed normally, confirmed predictions appearing via
   `GET /predictions/recent` (7 rows, all BENIGN — matching every prior test). Then
   **closed the API entirely and restarted it**, and called `/predictions/recent` again
   with no new capture started. All 9 prior predictions (2 more had come in during the
   restart window from the still-running capture thread/subprocess) were still there with
   their original IDs and timestamps intact.

This is the meaningful proof-point: an in-memory store (Step 4/5's original design) would
have returned an empty list after a restart. Getting the same data back after fully closing
and reopening the API is what actually demonstrates persistence, not just "the write
succeeded once." **Step 6 is complete and verified**, both bugs found were genuinely
external to the core logic (a PostgreSQL version behavior change, and a library API
change) rather than a fault in the pipeline's design.

---

### Step 4/5 — FastAPI serving layer

**Decision made before building:** keep the CSV-polling capture approach already verified
working in Step 3 (cicflowmeter `-c` mode → poll CSV → score), rather than switching to
cicflowmeter's `-u` mode (POST each flow as JSON directly to a URL). The POST-based
approach is architecturally cleaner and is the more natural long-term fit for a service
like this, but switching to it *at the same time* as building the API layer would stack two
unverified things together (a new transport mechanism + a new service). Kept the proven
approach for now; the POST-based redesign is a reasonable future improvement once the API
itself is stable.

**Refactor before building the API:** rather than duplicating the capture/scoring logic
between the existing `capture/live_score.py` script and the new API, pulled the shared
pieces (the `FEATURE_MAP`, `load_model`, `align_row`, `score_row`) into a new
`common/scoring.py` module that both now import. Rationale: this logic was hard-won (a real
package bug found and patched, a real column-mapping bug found and fixed) — duplicating it
between two files would mean any future fix has to be applied twice, and the two copies
could silently drift apart. `live_score.py` was rewritten to import from `common/` and now
does noticeably less — the CLI script's job is really just "wire cicflowmeter's subprocess
and the shared scorer together for terminal output," nothing more.

**What was built (`api/main.py`):**
- `POST /capture/start {interface}` — starts a background thread running the same
  cicflowmeter-subprocess + CSV-poll loop as the standalone script, but inside a FastAPI
  service instead of blocking a terminal.
- `POST /capture/stop` — stops the background thread and terminates the cicflowmeter
  subprocess cleanly.
- `GET /capture/status` — whether capture is currently running and on which interface.
- `GET /predictions/recent?limit=N` — most recent scored flows.
- `GET /predictions/summary` — count of predictions by label (quick way to see "how much
  BENIGN vs. attack traffic have we seen" without scrolling through raw records).
- `GET /health` — confirms the model loaded correctly at startup.

**Why in-memory storage for now, not straight to PostgreSQL:** wanted to verify the API's
shape (does starting/stopping capture via HTTP actually work, do the background thread and
FastAPI's request handling coexist cleanly) as its own independently-testable step, rather
than debugging "is the API broken" and "is the database wiring broken" at the same time.
The in-memory `deque` is explicitly capped and documented as a placeholder — Step 6 replaces
it with real persistence, and the API's shape (what each endpoint returns) shouldn't need to
change much when that happens, just where the data comes from internally.

**Threading note:** capture runs in a background `daemon=True` thread so it doesn't block
FastAPI's main request-handling loop, and a `threading.Event` is used to signal it to stop
cleanly from the `/capture/stop` endpoint rather than killing the thread abruptly.

**Verified:** ran the API for real (`uvicorn main:app --reload`, as Administrator),
called `POST /capture/start` with `{"interface": "Wi-Fi"}`, browsed normally, then called
`GET /predictions/recent` and `GET /predictions/summary` — both correctly returned scored
flows (5 total, all BENIGN, consistent with Step 3's result on the same kind of traffic).
No errors on first run. **Step 4/5 is complete and confirmed working**, not just built.

---

## Setup Instructions (for reference)

```bash
cd nids-project
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

PyShark/packet capture also needs Wireshark/tshark + Npcap (Windows) installed separately —
see Step 1 above for the exact install options used.

Training:
```bash
cd training
python train_model.py --data-dir ../data/raw --labels BENIGN DDoS "Brute Force" Infiltration --merge-labels "Brute Force=FTP-Patator,SSH-Patator"
```
