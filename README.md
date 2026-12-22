<!-- FEDS project README -->
<p align="center">
  <img src="assets/feds-banner.svg" alt="FEDS — File Encryption and Decryption System" width="100%">
</p>

<h1 align="center">FEDS</h1>
<p align="center"><strong>File Encryption and Decryption System</strong></p>
<p align="center">
  A Flask-based file security application for encrypting files and restoring them with a passphrase.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Flask-Web%20App-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask">
  <img src="https://img.shields.io/badge/Cryptography-AES--GCM-6C4CE4?style=for-the-badge" alt="AES-GCM">
  <img src="https://img.shields.io/badge/Status-Development-00A884?style=for-the-badge" alt="Development status">
</p>

<p align="center">
  <a href="#-overview">Overview</a> •
  <a href="#-features">Features</a> •
  <a href="#-technology">Technology</a> •
  <a href="#-getting-started">Get started</a> •
  <a href="#-project-structure">Structure</a> •
  <a href="#-security-notice">Security</a>
</p>

---

## 🔐 Overview

**FEDS (File Encryption and Decryption System)** is a Python and Flask project focused on protecting files through password-based authenticated encryption. It provides a web interface for file encryption and decryption, with supporting security controls and operation-history components.

The repository includes the application source, encryption modules, templates, static assets, and automated tests.

## ✨ Features

- **File encryption** — encrypt supported uploads into the application's encrypted-file format.
- **File decryption** — authenticate and restore encrypted files using the correct passphrase.
- **Authenticated encryption** — uses AES-256-GCM so encrypted data is checked for tampering during decryption.
- **Password-based key derivation** — derives encryption keys with PBKDF2-HMAC-SHA256.
- **Dashboard and activity history** — Flask pages for viewing operation statistics and recent activity.
- **Security controls** — includes request validation, CSRF-token checks, rate limiting, security headers, and private storage setup.
- **Automated tests** — test modules are included in the `tests/` directory.

## 🧰 Technology

| Area | Tools |
|---|---|
| Language | Python |
| Web framework | Flask |
| Cryptography | cryptography, AES-256-GCM |
| Key derivation | PBKDF2-HMAC-SHA256 |
| Database layer | Flask-SQLAlchemy / SQLAlchemy |
| Front end | HTML, CSS, JavaScript |
| Testing | pytest |

## 🚀 Getting started

### 1. Clone the repository

```bash
git clone https://github.com/AiMuzu/FEDS.git
cd FEDS
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Run the application

```bash
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### 5. Run the tests

```bash
python -m pytest
```

> Run the application and tests in a local development environment first. Review your configuration and storage settings before exposing the application to a network.

## 📁 Project structure

```text
FEDS/
├── app.py
├── config.py
├── security.py
├── routes.py
├── database/
├── encryption/
├── templates/
├── static/
├── tests/
├── utils/
├── labs/
├── requirements.txt
└── README.md
```

## 🛡️ Security notice

FEDS is a project under active development and is provided for learning and evaluation. It has not been presented as a professionally audited production security product.

- Do not upload real passwords, API keys, private keys, personal documents, database files, or encrypted user data to the repository.
- Keep local secrets and runtime data out of version control.
- Use strong, unique passphrases and keep a secure backup of important original files.
- Review the code and deployment configuration before using it with sensitive data or exposing it publicly.

If you discover a security issue, please avoid posting sensitive exploit details in a public issue. Contact the repository owner privately.

## 🧪 Development

Contributions, bug reports, and suggestions are welcome. Please include clear reproduction steps for bugs and run the relevant tests before submitting changes.

## 👤 Author

**AiMuzu**  
GitHub: [@AiMuzu](https://github.com/AiMuzu)

---

<p align="center">
  <strong>FEDS</strong> · Protect your files. Keep control of your data.
</p>
