"""
DELIBERATELY VULNERABLE SAMPLE FILE — for testing the scanner.
DO NOT use any of this code in production!
"""
import os
import pickle
import subprocess
import hashlib
import random
import yaml
import sqlite3

# ── Hardcoded Secrets ─────────────────────────────────────────────────────────
SECRET_KEY = "supersecret123abc"
API_KEY = "AIzaSyBxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
DB_PASSWORD = "admin123"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

DEBUG = True

# ── SQL Injection ─────────────────────────────────────────────────────────────
def get_user(conn, username):
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)   # SQL injection via string concatenation
    return cursor.fetchall()

def get_product(conn, product_id):
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM products WHERE id = {product_id}")  # f-string SQL
    return cursor.fetchall()

# ── Command Injection ─────────────────────────────────────────────────────────
def ping_host(host):
    os.system("ping -c 1 " + host)  # Command injection

def run_command(cmd):
    subprocess.run(cmd, shell=True)  # subprocess shell=True

# ── Insecure Deserialization ──────────────────────────────────────────────────
def load_user_session(data):
    return pickle.loads(data)  # Critical: arbitrary code execution

def load_config(stream):
    return yaml.load(stream)  # yaml.load without SafeLoader

# ── Code Injection ────────────────────────────────────────────────────────────
def execute_formula(formula):
    return eval(formula)  # eval with user input

# ── Weak Crypto ──────────────────────────────────────────────────────────────
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # MD5 for password

def hash_token(token):
    return hashlib.sha1(token.encode()).hexdigest()  # SHA1

# ── Insecure Randomness ───────────────────────────────────────────────────────
def generate_token():
    return str(random.randint(100000, 999999))  # Predictable OTP

# ── Path Traversal ────────────────────────────────────────────────────────────
def read_file(filename):
    with open("/var/app/uploads/" + filename) as f:  # path traversal
        return f.read()

# ── SSL Disabled ─────────────────────────────────────────────────────────────
import ssl
import urllib.request

def fetch_data(url):
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(url, context=ctx)

# ── Flask Debug Mode ─────────────────────────────────────────────────────────
# app.run(debug=True)  — simulated vulnerability
ALLOWED_HOSTS = ['*']

# ── Race Condition ────────────────────────────────────────────────────────────
import tempfile
def create_temp():
    return tempfile.mktemp()  # TOCTOU race condition
