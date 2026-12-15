# Sentinel — AI-Based Phishing Email Detector

A beginner-friendly local web app that combines a scikit-learn text classifier with readable email and URL checks. It runs with Flask, stores a short scan history in SQLite, and does not send email content to an external detection service.

> **Important:** This hackathon demo trains on a small, bundled set of labeled example messages. Its probability and risk score are estimates, not a security guarantee. It is not independently benchmarked and should not be used as the only defense for real accounts or organizations.

## What it does

- Accepts pasted email text and returns a risk score from 0 to 100 and Low, Medium, or High risk.
- Trains a TF-IDF + Multinomial Naive Bayes classifier from `data/sample_emails.csv`.
- Checks for common pressure, credential, payment, and account-threat wording.
- Finds pasted HTTP/HTTPS links and flags a few observable URL properties; it never opens or follows links.
- Explains the signals used in each scan and keeps the latest 25 scan summaries in SQLite.
- Keeps email text in the browser request to this local Flask app; SQLite stores only a 240-character preview, not the full message.

## 1. Open a terminal in this folder

In VS Code, choose **Terminal → New Terminal**. The project expects the existing Windows virtual environment at `.\venv`.

## 2. Activate the virtual environment

In PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use the interpreter directly in the next steps:

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 3. Install project dependencies

With the environment activated:

```powershell
python -m pip install -r requirements.txt
```

## 4. Train the model

The app trains and saves a model automatically the first time it starts. To train it explicitly:

```powershell
python train_model.py
```

Training reads the labeled sample messages from `data/sample_emails.csv` and writes the model artifact under `instance/`.

## 5. Start the dashboard

```powershell
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser. Paste an email into the analyzer and select **Scan for threats**. Press `Ctrl+C` in the terminal to stop Flask.

## Run the tests

```powershell
python -m unittest discover -s tests -v
```

## Project layout

```text
app.py                    Flask routes and SQLite scan history
detector.py               Model loading, URL inspection, and risk explanations
train_model.py            scikit-learn training code
data/sample_emails.csv    Small, labeled training example set
templates/index.html      Dashboard page
static/style.css          Responsive dark-blue styles
static/app.js             Scan form, result rendering, and history
tests/test_app.py         API and detector integration tests
instance/                 Generated local model and SQLite database
```

## About the score and training examples

The model probability is learned from the small labeled CSV, then combined with transparent rules for the displayed risk score: 65% model probability and 35% rule score. The bundled examples are manually written for this demo; they are not a sourced or representative corpus of current phishing or legitimate email. No accuracy claim is made. Expand and validate the dataset on a separate, representative, appropriately licensed corpus before relying on the result. Avoid putting private emails in the training data.
