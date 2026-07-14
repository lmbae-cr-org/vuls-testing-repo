import os
import pickle
import subprocess
import sqlite3
import yaml
import hashlib
import tempfile
from flask import Flask, request, render_template_string, redirect, make_response, send_file

app = Flask(__name__)

# Vuln: Hardcoded secret key
app.secret_key = "super_secret_key_12345"

# Vuln: Hardcoded database credentials
DB_HOST = "prod-db.example.com"
DB_USER = "admin"
DB_PASSWORD = "P@ssw0rd123!"
API_KEY = "sk-proj-abc123def456ghi789"


def get_db():
    conn = sqlite3.connect("app.db")
    return conn


# Vuln: SQL Injection
@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    db = get_db()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    result = db.execute(query).fetchone()
    if result:
        resp = make_response(redirect("/dashboard"))
        # Vuln: Cookie without secure/httponly flags
        resp.set_cookie("session_id", str(result[0]))
        return resp
    return "Login failed", 401


# Vuln: Reflected XSS
@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template_string(f"<h1>Results for: {query}</h1>")


# Vuln: Command Injection
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    result = os.popen(f"ping -c 1 {host}").read()
    return f"<pre>{result}</pre>"


# Vuln: Command Injection via subprocess with shell=True
@app.route("/lookup")
def lookup():
    domain = request.args.get("domain", "")
    result = subprocess.check_output(f"nslookup {domain}", shell=True)
    return result


# Vuln: Path Traversal
@app.route("/download")
def download():
    filename = request.args.get("file", "")
    filepath = os.path.join("/var/uploads", filename)
    return send_file(filepath)


# Vuln: Insecure Deserialization
@app.route("/load_session", methods=["POST"])
def load_session():
    data = request.get_data()
    session_data = pickle.loads(data)
    return str(session_data)


# Vuln: SSRF
@app.route("/fetch")
def fetch_url():
    import requests
    url = request.args.get("url", "")
    response = requests.get(url)
    return response.text


# Vuln: YAML deserialization (arbitrary code execution)
@app.route("/parse_config", methods=["POST"])
def parse_config():
    data = request.get_data(as_text=True)
    config = yaml.load(data)
    return str(config)


# Vuln: Weak hashing algorithm for passwords
@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    password_hash = hashlib.md5(password.encode()).hexdigest()
    db = get_db()
    db.execute(
        f"INSERT INTO users (username, password) VALUES ('{username}', '{password_hash}')"
    )
    db.commit()
    return "Registered"


# Vuln: Open Redirect
@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "/")
    return redirect(url)


# Vuln: XML External Entity (XXE)
@app.route("/parse_xml", methods=["POST"])
def parse_xml():
    from lxml import etree
    data = request.get_data()
    parser = etree.XMLParser(resolve_entities=True)
    doc = etree.fromstring(data, parser)
    return etree.tostring(doc).decode()


# Vuln: Temporary file with predictable name
@app.route("/export")
def export_data():
    tmp_path = "/tmp/export_data.csv"
    with open(tmp_path, "w") as f:
        f.write("id,name,email\n1,admin,admin@example.com")
    return send_file(tmp_path)


# Vuln: Debug mode enabled in production
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=8080)
