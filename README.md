# QR Sentinel — QR Phishing Detection System

A Flask web application built around the QR scanner and trained model from the supplied Google Colab notebooks. It can analyze a QR-code image, scan live through a laptop webcam, or assess a web address entered manually. URL scans use the local model; optional OpenAI analysis is available for non-URL QR content.

> **Safety note:** This is a URL-text risk estimate, not a guarantee of safety. The application never opens a submitted URL, follows redirects, or fetches a destination website.

## Features

- **QR image upload:** Click “Choose QR image” to open the system file picker, or drop an image into the upload area. PNG, JPG, JPEG, or WEBP images up to 5 MB are supported; preview the image and click “Analyze QR image” to start its scan.
- **Live webcam:** The browser captures 640 × 480-or-smaller frames every 200 ms and sends them to the local Flask app for QR decoding. Scanning stops after 30 seconds if no QR is found. Video is not recorded or stored.
- **URL analysis:** Enter an HTTP/HTTPS address or a bare domain such as `example.com`.
- **Model result:** Shows the predicted class and phishing probability from the supplied TF-IDF + Logistic Regression pipeline.
- **Non-URL QR analysis:** With user consent, non-URL QR text is sent to OpenAI for a summary, risk factors, recommendations, and an uncalibrated phishing-risk estimate. Wi-Fi passwords are masked before sending.
- **Scan history:** Saves up to 100 recent records in SQLite locally, or PostgreSQL when `DATABASE_URL` is configured.
- **Wi-Fi QR privacy:** Wi-Fi passwords are masked before analysis and storage. A Wi-Fi QR alone cannot prove that the network is genuine.

## Start the project on Windows

Use Python 3.10 or 3.11 for the smoothest compatibility with the saved scikit-learn model.

1. Open this folder in VS Code: `QR_Phishing_Detection_System`.
2. Open the VS Code terminal (PowerShell) and create a virtual environment:

   ```powershell
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, allow it for this terminal only:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   ```

3. Install dependencies:

   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

4. Start Flask:

   ```powershell
   python run.py
   ```

5. Open **http://127.0.0.1:5000** in Chrome or Edge. Webcam access works on `localhost` after you grant camera permission.

The database is created automatically the first time the app starts. Without `DATABASE_URL`, local development uses `database/scans.db` (SQLite). Set `DATABASE_URL` to a PostgreSQL connection URL in the deployment environment to use PostgreSQL. Never commit database credentials, `OPENAI_API_KEY`, or a `.env` file. Existing SQLite history is not automatically copied to PostgreSQL.

Non-URL AI analysis requires `OPENAI_API_KEY`; URL scans work without it. For local development, the app reads this key from the ignored `.env` file or the process environment. The scanner shows an opt-in notice before sending non-URL QR text to OpenAI. Wi-Fi passwords are masked first. AI scores are uncalibrated estimates, do not verify who created the QR, and may incur API charges. Do not submit confidential content.

Keep the terminal open while using the site; press `Ctrl+C` to stop the server.

## Deploy on Render

The repository includes a Render Blueprint in `render.yaml`. To deploy it:

1. Sign in to the [Render Dashboard](https://dashboard.render.com).
2. Choose **New > Blueprint** and connect `Tehmeena-bb/QR-Checking`.
3. Keep the Blueprint settings from `render.yaml` and deploy the `qr-checking` web service.

The Blueprint pins Python 3.11.11 for the saved model, installs the dependencies, and starts the app with Gunicorn. Add your OpenAI API key as the `OPENAI_API_KEY` secret in the Render service's environment settings; never put the key in GitHub. URL scans do not require the key. The app uses SQLite by default, but Render's free service filesystem is temporary, so scan history may be lost when the service restarts or redeploys. To keep history, attach a PostgreSQL database and set the service's `DATABASE_URL` environment variable to its connection string; the app already supports this.

### If the model does not load

The model was exported with scikit-learn 1.6.1 and includes the TF-IDF vectorizer and Logistic Regression classifier. The requirements file pins that version to avoid model-version compatibility warnings. If you replace the model with a different export, install the scikit-learn version that was used to save that replacement.

```powershell
pip install "scikit-learn==1.6.1"
```

Do not replace or re-train the model unless you intend to change the model used by the app. A successful Flask startup means the model loaded.

## Project map — what each file does

| Path | Purpose |
| --- | --- |
| `run.py` | Starts the local Flask development server. |
| `requirements.txt` | Python packages required by the app. |
| `.gitignore` | Excludes virtual environments, caches, and the local database. |
| `backend/app.py` | Flask routes, JSON APIs, model coordination, SQLite/PostgreSQL history, and upload limits. |
| `backend/non_url_analyzer.py` | Redacts Wi-Fi passwords and requests structured non-URL QR reports from OpenAI. |
| `backend/predictor.py` | Loads the saved model and converts its output into a phishing/safe result and probabilities. |
| `backend/qr_scanner.py` | Decodes QR content from uploaded images and webcam frames with OpenCV. |
| `backend/url_validator.py` | Accepts HTTP/HTTPS URLs, normalizes bare domains, and rejects unsupported input. |
| `backend/__init__.py` | Marks `backend` as a Python package. |
| `models/logistic_tfidf_model.pkl` | **Required at runtime.** The trained pipeline used for predictions. |
| `models/model_comparison.csv` | Training notebook's comparison results; documentation/reference only, not loaded by the app. |
| `templates/base.html` | Shared page layout, navigation, and footer. |
| `templates/index.html` | Landing page and links to the three scanner features. |
| `templates/scanner.html` | Image upload, live webcam, and manual URL interface. |
| `templates/result.html` | Full report for one saved scan. |
| `templates/history.html` | Recent local scan history. |
| `templates/about.html` | Method, privacy, and model limitations. |
| `static/css/style.css` | Responsive visual design and component styles. |
| `static/js/app.js` | Responsive navigation menu behavior. |
| `static/js/scanner.js` | Upload, URL form, camera capture loop, API calls, and result presentation. |
| `static/images/` | Place for optional project images or a logo. |
| `database/` | Local SQLite database location used when `DATABASE_URL` is not configured. |
| `uploads/` | Reserved for future temporary-upload handling; this version processes image bytes in memory and stores no uploaded image. |
| `tests/test_app.py` | Focused tests for URL validation, API input handling, and QR decoding errors. |
| `docs/VIDEO_DEMO_SCRIPT.md` | Short demo-video recording plan and narration. |

## Which of the downloaded model files are used?

The downloaded `QR_Phishing_Models` folder contains several artifacts. This app copies only the Logistic Regression pipeline and the comparison CSV into its `models/` folder:

- **`logistic_tfidf_model.pkl` — used.** The training notebook builds and saves one scikit-learn `Pipeline` containing a character n-gram `TfidfVectorizer` followed by `LogisticRegression`. The app uses that pipeline directly, so a separate vectorizer file is not needed.
- **`model_comparison.csv` — included for reference only.** It records the notebook's reported model comparison. It is not a runtime dependency, and the reported metrics are not a guarantee of real-world performance.
- **`feature_columns.pkl` — not used.** It describes handcrafted URL features for the alternative Random Forest/XGBoost models; the selected TF-IDF pipeline does not use it.
- **`url_feature_function.pkl` — not used.** It supports handcrafted URL-feature extraction for alternative models, not the selected TF-IDF pipeline.
- **`random_forest_model.pkl` and `xgboost_model.pkl` — not used.** They are alternative models. This app uses the Logistic Regression pipeline selected in the scanner notebook.

The two original `.ipynb` notebooks stay in the parent folder and are not required to run this web app. They are useful as the training/scanner reference.

## Verify / run tests

Install the requirements first, then from this project folder run:

```powershell
python -m unittest discover -s tests -v
```

For webcam use, open the app on `http://127.0.0.1:5000` or another HTTPS origin and allow camera access in the browser. Browsers block camera access from ordinary non-secure network addresses. If a camera is busy in another app, close that app and restart the scan.

## Project limitations

- The model scores URL text. It does not retrieve the page, inspect page content, verify certificates, check live blocklists, or evaluate redirects.
- Dataset and test-split metrics in the training notebook may not reflect new phishing campaigns or unseen domains.
- A “likely safe” classification is not a safety guarantee. Verify links independently before entering credentials or payment details.
- Uploaded image bytes are processed in memory and are not persisted. Scan text/URLs and model outcomes are saved locally in the history database.
- The Flask development server is for local use; deploy with the production WSGI server configured in `render.yaml`.
