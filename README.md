# Field Drug Reader

AI-Assisted Digital Reader for Field Drug Testing (Mini Project, Dept. of ECE, Dr. AIT).

> **Disclaimer:** Presumptive screening aid only — not a confirmatory or forensic test.

## Features
- **Reference-Card Calibration (`calibrate.py`)**: Detects the 4 corner markers on the 140×90 mm card, straightens perspective, applies a 3×3 colour correction matrix using the 6 reference patches, and performs image quality checks.
- **ML Classification (`features.py`, `train.py`, `pipeline.py`)**: Extracts 13 LAB/HSV + ΔE colorimetric features and classifies the strip pad with a confidence gate (τ).
- **Tamper-Evident Audit Log (`app.py`)**: Hashes the **original uploaded bytes** with SHA-256 before analysis, records UTC timestamps + operator details in SQLite, and stores the exact original image for byte-for-byte verification.
- **Modern Forensic UI (`templates/`, `static/`)**:
  - **Dashboard (`/`)**: Hero overview, drag-and-drop / browse / mobile camera capture, instant preview with retake/remove, animated step-by-step analysis progress, radial confidence gauge, PASS/FAIL quality check cards, straightened card preview, and print-ready report view.
  - **History (`/history`)**: KPI summary strip, search, date filters (`from`/`to`), status filter pills, responsive table/mobile cards, pagination, slide-over record detail drawer, and CSV/JSON export.
  - **Verification (`/verify`)**: Record lookup by ID and constant-time SHA-256 file integrity verification.

## Installation

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

## Running the App

```bash
python app.py
```

Open:
- On this computer: `http://localhost:5000`
- On a phone on the same Wi-Fi: `http://<laptop-IP>:5000`

## Retraining / Calibrating with New Photos

```bash
python generate_card.py                           # Generate printable 140x90 mm reference_card.png
python calibrate.py --measure-card photo.jpg  # Optional: measure empty card in daylight
python train.py                               # Train & compare LR vs SVM vs RF on dataset/
```

Check a single photo:
```bash
python calibrate.py photo.jpg                 # Writes debug_card_corrected.jpg
```

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Model status, metadata, and record count |
| `POST` | `/api/test` | Analyze uploaded image (`image`, `operator`) and save record |
| `GET` | `/api/records` | Search, date/status filter, and paginate (`?q=&result=&date_from=&date_to=&limit=&offset=`) |
| `GET` | `/api/records/<id>` | Full details for a single record |
| `GET` | `/api/records/export.csv` | Export filtered records as CSV |
| `GET` | `/api/records/export.json` | Export filtered records as JSON |
| `POST` | `/api/verify` | Verify uploaded file against stored SHA-256 (`record_id`, `image`) |
| `GET` | `/images/<id>` | Serve stored original image |

## Project Structure

```text
field-drug-reader/
├── app.py                  # Flask server, REST API, SQLite audit store
├── pipeline.py             # End-to-end analysis pipeline + confidence gate
├── calibrate.py            # Marker detection, perspective warp, colour calibration
├── features.py             # 13 LAB/HSV colorimetric features + ΔE
├── train.py                # Model comparison & training script
├── card_spec.py            # 140x90 mm reference card layout spec
├── generate_card.py            # Printable card generator
├── generate_test_data.py  # Synthetic practice dataset generator
├── measured_patches.json   # Measured reference patch values
├── reference_card.png      # Printable reference card
├── requirements.txt        # Python dependencies
├── models/
│   └── model.joblib        # Trained classifier bundle
├── results/                # Training report & confusion matrix
├── static/
│   ├── style.css           # Responsive forensic UI design system
│   └── app.js              # XSS-safe helpers, gauge & quality check renderers
└── templates/
    ├── base.html           # Shared navigation shell
    ├── index.html          # Main Dashboard
    ├── history.html        # History, filters, pagination & detail drawer
    └── verify.html         # Record lookup & SHA-256 verification
```
