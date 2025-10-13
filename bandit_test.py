# bandit_bad_examples.py
# Purpose: collection of insecure patterns to trigger Bandit rules for testing.
# WARNING: This file intentionally contains insecure code. Do NOT run in production.

# ---------------------------
# 1) Hardcoded password (B105)
# ---------------------------
def connect_db_hardcoded():
    # B105
    password = os.environ.get('DB_PASSWORD', 'default_password')
    print("Connecting to DB with password:", password)


# -------------------------------------
# 2) Using pickle for deserialization (B301 / B302)
# -------------------------------------
import pickle

def load_pickle_untrusted(file_path):
    # B301/B302
    with open(file_path, "rb") as f:
        obj = pickle.load(f)
    return obj


# -------------------------------------
# 3) Unsafe subprocess usage (B602 / B603 / B607 / B608)
# -------------------------------------
import subprocess

def delete_file_vulnerable(filename):
    # B602/B603/B607/B608 - shell=True + string formatting
    # WARNING: Do NOT call this with real filenames you care about.
    subprocess.call(f"rm -rf {filename}", shell=True)


# ---------------------------
# 4) SQL injection via string concat (B608)
# ---------------------------
import sqlite3

def get_user_vulnerable(name):
    # B608
    conn = sqlite3.connect(':memory:')
    # setup small table for illustration
    conn.execute("CREATE TABLE users(name TEXT, age INT)")
    conn.execute("INSERT INTO users VALUES ('alice', 30)")
    query = "SELECT * FROM users WHERE name = ?"
    return list(conn.execute(query))


# ---------------------------
# 5) yaml.load() insecure (B506)
# ---------------------------
import yaml

def load_config_untrusted(path):
    # B506
    with open(path, 'r') as f:
        cfg = yaml.load(f)  # unsafe: should use safe_load
    return cfg


# ---------------------------
# 6) Use of random for secrets (B311)
# ---------------------------
import random
import string

def generate_token_insecure(length=20):
    # B311 - not cryptographically secure
    return ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(length))


# ---------------------------
# 7) Weak hash algorithm MD5 (B303)
# ---------------------------
import hashlib

def hash_password_md5(password):
    # B303
    return hashlib.md5(password.encode()).hexdigest()


# ---------------------------
# 8) eval() on user input (B307)
# ---------------------------
def run_user_code(user_input):
    # B307
    return eval(user_input)


# ---------------------------
# 9) assert used for security checks (B101)
# ---------------------------
class User:
    def __init__(self, name, is_admin=False):
        self.name = name
        self.is_admin = is_admin

def perform_admin_action(user: User):
    # B101 - assertions can be stripped with -O
    assert user.is_admin, "User is not admin"
    return "performed admin action"


# ---------------------------
# 10) Example: insecure HTTP request (optional)
#     (not in your original list but common; triggers network/transport checks)
# ---------------------------
import urllib.request

def fetch_insecure(url):
    # Example of not verifying SSL or using plain HTTP (context omitted intentionally)
    return urllib.request.urlopen(url).read()


# ---------------------------
# main: demonstration (does NOT execute destructive calls)
# ---------------------------
if __name__ == "__main__":
    print("Bandit test file. Do not run dangerous functions with real input.")
    # safe examples / small demos:
    print("Hardcoded password example:", connect_db_hardcoded.__name__)
    # Demonstrate insecure token generation (safe to call)
    print("Insecure token sample:", generate_token_insecure(8))
    # Demonstrate md5 hashing (safe to call)
    print("MD5 of 'password':", hash_password_md5("password"))
    # Demonstrate SQL injection pattern with a harmless input
    print("SQL query result (harmless input):", get_user_vulnerable("alice"))
    # Do NOT call delete_file_vulnerable or eval with untrusted input in this demo.
