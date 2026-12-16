# TGS Calibrate | Instrument calibration pilot

Run locally with Python 3.11+ from the extracted directory.

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python test.py
    export ADMIN_EMAIL=admin@example.org
    read -rsp 'Initial admin password (12+ characters) ' ADMIN_PASSWORD
    export ADMIN_PASSWORD
    export PLANT_TZ=UTC
    python app.py

Open http://localhost:5000 and sign in. Initial credentials apply only to a new DB. Keep plant.db private. Set SECRET to a persistent random value for session continuity. Use a local test environment with synthetic data.

## Walkthrough

Create accounts under Users. Match the manager department to the asset department exactly. Add an instrument, open its record and expand Upload certificate. Open Verifications to review the file. Refresh for a fresh five-minute preview. Verification records the current interval against the calibration date. Edits affect future verifications only. Due today counts as overdue. Pending replacements preserve the prior status except failures immediately quarantine the tool. A verified pass clears the hold. Repair evidence requires manual review. Resolve pending documents before retirement. The register includes retired assets.

## Notifications

Schedule the following in a CRON_TZ-aware crontab with the same IANA zone as PLANT_TZ. Adjust paths and load the same private environment for each run.

    CRON_TZ=UTC
    5 0 * * * cd /path/to/app && .venv/bin/python app.py alerts

Without SMTP_HOST the job only queues messages in notices. To send, configure SMTP_HOST, SMTP_FROM, SMTP_USER, SMTP_PASSWORD for implicit TLS on port 465 and BASE_URL for record links. Rejections wait for the next run. Reminders run at 30, 15 and 7 days, then days 0, 1, 2 and each seventh overdue day. Retries reuse queued keys. A crash after delivery before commit could repeat mail. Check failed or stale queued mail before retrying.

## Production gaps

Flask development server, server-rendered HTML and SQLite including document blobs. Append-only triggers protect history and audit from ordinary updates, not database administrators. Audit uses asset IDs for document actions. No production infrastructure is provisioned. Before live use implement PostgreSQL migrations, private versioned object storage and retention, encrypted backups and recovery drills, hardened HTTPS hosting, login throttling, password reset, user maintenance, optional SSO, upload malware scanning, durable mail delivery and monitoring. Add pagination, native spreadsheet and PDF generation if required beyond CSV and browser print, and bulk import. Validate permissions, data integrity, review controls, alert delivery, mobile layouts and applicable ISO procedures with the plant. This pilot does not physically interlock equipment.
