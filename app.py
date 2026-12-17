from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import re
from datetime import datetime

app = Flask(__name__)

# डेटाबेस सेटअप (ऑटोमैटिक टेबल बनाएगा)
def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            reasons TEXT NOT NULL,
            scan_time TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# Phishing चेक करने का मुख्य लॉजिक
def analyze_url(url):
    score = 0
    reasons = []

    # 1. HTTPS चेक
    if not url.startswith("https://"):
        score += 30
        reasons.append("No HTTPS (SSL Certificate missing)")

    # 2. URL की लंबाई चेक
    if len(url) > 75:
        score += 20
        reasons.append("URL is unusually long")

    # 3. '@' सिंबल चेक (रीडायरेक्ट ट्रिक)
    if "@" in url:
        score += 35
        reasons.append("Contains '@' symbol (Redirection trick)")

    # 4. IP एड्रेस का इस्तेमाल चेक
    ip_pattern = r"http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    if re.match(ip_pattern, url):
        score += 40
        reasons.append("Uses raw IP address instead of domain name")

    # 5. संदिग्ध (Suspicious) शब्द चेक
    suspicious_words = ['login', 'verify', 'free', 'update', 'bank', 'secure', 'offer', 'win', 'paypal', 'account']
    found_words = [word for word in suspicious_words if word in url.lower()]
    if found_words:
        score += 25
        reasons.append(f"Suspicious keywords found: {', '.join(found_words)}")

    # 6. बहुत ज्यादा हाइफन (-) चेक
    if url.count('-') > 3:
        score += 15
        reasons.append("Too many hyphens (-) in domain")

    # फाइनल स्टेटस तय करना
    score = min(score, 100)
    if score >= 50:
        status = "High Risk (Phishing)"
    elif score >= 25:
        status = "Suspicious"
    else:
        status = "Safe"
        if not reasons:
            reasons.append("No obvious threats detected")

    return status, score, " | ".join(reasons)

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    if request.method == 'POST':
        url = request.form.get('url').strip()
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            
        status, score, reasons = analyze_url(url)
        scan_time = datetime.now().strftime("%d-%b-%Y %I:%M %p")

        # डेटाबेस में सेव करें
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("INSERT INTO scan_history (url, status, risk_score, reasons, scan_time) VALUES (?, ?, ?, ?, ?)",
                  (url, status, score, reasons, scan_time))
        conn.commit()
        conn.close()

        result = {'url': url, 'status': status, 'score': score, 'reasons': reasons}

    # डेटाबेस से पुरानी हिस्ट्री और स्टैट्स निकालें
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT 10")
    history = c.fetchall()
    
    c.execute("SELECT COUNT(*) FROM scan_history")
    total_scans = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM scan_history WHERE status LIKE '%High Risk%'")
    threats_found = c.fetchone()[0]
    conn.close()

    return render_template('index.html', result=result, history=history, total=total_scans, threats=threats_found)

@app.route('/clear')
def clear_history():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("DELETE FROM scan_history")
    conn.commit()
    conn.close()
    return redirect(url_for('index'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)