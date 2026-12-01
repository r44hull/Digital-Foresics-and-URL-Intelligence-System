# Digital-Foresics-and-URL-Intelligence-System
This project is a Python web application for digital file forensics and URL threat scoring. It uses Django for the backend, SQLite for storage, and HTML, CSS, and JavaScript for the interface.
Investigators can upload a file, scan a URL, and review a risk score of LOW, MEDIUM, or HIGH. Staff can review users, reports, search history, and URL scans from the admin console.
## Project Structure
- `manage.py`: Django command-line entry point.
- `forensics_system/`: Project settings, root URL routing, and WSGI/ASGI entry points.
- `investigation/`: Application code (models, views, forms, URL scoring, file analysis).
- `investigation/migrations/`: Database schema migrations.
- `templates/`: HTML pages for the investigator console, URL reports, accounts, and admin.
- `static/`: CSS and other frontend assets.
- `media/`: Uploaded files created at runtime. Do not commit personal uploads.
- `db.sqlite3`: Local SQLite database created after migrations. Do not commit it if it contains real data.
- `requirements.txt`: Python packages required to run the project.
## How to Set Up and Run the Project
### Step 1: Prerequisites
1. **Python:** Install Python 3.10 or later and make sure `python` works in your terminal.
2. **pip:** Python’s package installer is included with a normal Python install.
3. **Git:** Needed only if you are cloning the repository.
### Step 2: Setup
1. **Get the project:**
   - Clone the repository, or download the project folder.
   - Open a terminal in the project root (the folder that contains `manage.py`).
2. **Create and activate a virtual environment:**
   - Windows:
     ```bat
     python -m venv venv
     venv\Scripts\activate
     ```
   - Linux/macOS:
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```
3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Create the database tables:**
   ```bash
   python manage.py migrate
   ```
   SQLite is used by default. No separate database server is required.
5. **Create an investigator account** (pick one):
   - Start the server and open [http://127.0.0.1:8000/signup/](http://127.0.0.1:8000/signup/), or
   - Create a staff admin from the terminal:
     ```bash
     python manage.py createsuperuser
     ```
6. **Optional sample file records:**
   ```bash
   python manage.py seed_data
   ```
   This adds a few example file-analysis rows. They are not tied to a login.
### Step 3: Run
1. From the project root, with the virtual environment active:
   ```bash
   python manage.py runserver
   ```
2. Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/).
3. Stop the server with `CTRL+C` (Windows: `CTRL+BREAK` also works).
## Main Pages
| Page | URL |
| --- | --- |
| Sign in | http://127.0.0.1:8000/login/ |
| Create account | http://127.0.0.1:8000/signup/ |
| Dashboard | http://127.0.0.1:8000/ |
| Analyze a file or URL | http://127.0.0.1:8000/analyze/ |
| Staff sign in | http://127.0.0.1:8000/admin-login/ |
| Staff overview | http://127.0.0.1:8000/admin-dashboard/ |
| Django admin | http://127.0.0.1:8000/admin/ |
The Analyze page has two tools:
- **Analyze File** — PDF, JPG, PNG, LOG, TXT, and ENV uploads. The scan extracts metadata and looks for emails, URLs, IP addresses, and suspicious keywords.
- **Threat Intelligence** — paste a URL. The score uses length, phishing keywords, suspicious top-level domains, IP hosts, URL shorteners, hyphen use, and HTTPS.
Risk bands for both tools:
- **0–29:** LOW
- **30–69:** MEDIUM
- **70–100:** HIGH
Each URL scan is stored as a URL analysis record and also written to search history. Recent URL scans appear on the dashboard.
## Sample Login Credentials
There are no built-in passwords in the repository. Create them locally:
- **Investigator:** register at `/signup/`.
- **Staff / admin:** run `python manage.py createsuperuser`, then sign in at `/admin-login/`. The account must have staff status. `createsuperuser` sets that by default.
## What the System Stores
- **Analysed files:** filename, type, risk score, category, explanation, metadata, and detected emails, URLs, and IPs.
- **URL analyses:** URL, risk score, category, written reasons, user, and scan time.
- **Activity, search history, and reports:** used by the staff console.
- **Accounts:** Django’s built-in user table.
## Troubleshooting
- **`python` is not recognized:** Install Python and select “Add python.exe to PATH”, or use `py manage.py runserver` on Windows.
- **Module not found (`django`, `pypdf`, `PIL`, `crispy_forms`):** Activate the virtual environment and run `pip install -r requirements.txt` again.
- **Port already in use:** Another program is using port 8000. Stop it, or run `python manage.py runserver 8080` and open [http://127.0.0.1:8080/](http://127.0.0.1:8080/).
- **Page asks you to sign in:** The dashboard and Analyze page require a login. Create an account at `/signup/`.
- **Admin console says access denied:** The user must be a staff user. Create one with `python manage.py createsuperuser`.
- **Uploaded file or image does not appear:** Confirm the server was started with `DEBUG` on (the default in this project) so `media/` files are served.
- **Database errors after pulling new code:** Run `python manage.py migrate` again.
## Notes
- This is a development setup. `DEBUG` is on and the secret key in `forensics_system/settings.py` is for local use only. Change both before any public deployment.
- Before pushing to GitHub, do not commit `venv/`, `__pycache__/`, `db.sqlite3` if it holds private scans, or files inside `media/uploads/`.
- If you change a model, create a new migration with `python manage.py makemigrations` and apply it with `python manage.py migrate`.
Django==6.0.3
django-crispy-forms==2.6
crispy-bootstrap5==2026.3
pypdf==6.9.2
pillow==12.1.1
