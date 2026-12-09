import hashlib
import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# Vulnerability 1: Hardcoded secret key
app.config["SECRET_KEY"] = "dev-hardcoded-secret-123"


def get_db():
  return sqlite3.connect("users.db")


@app.route("/login", methods=["POST"])
def login():
  username = request.form.get("username", "")
  password = request.form.get("password", "")

  # Vulnerability 2: SQL Injection via string formatting
  query = (
      f"SELECT id, password_hash FROM users WHERE username = '{username}'"
  )
  conn = get_db()
  cursor = conn.cursor()
  cursor.execute(query)
  user = cursor.fetchone()
  conn.close()

  # Vulnerability 3: Weak MD5 hash without per-user salt
  pwd_hash = hashlib.md5(password.encode()).hexdigest()

  if user and user[1] == pwd_hash:
    return f"Welcome {username}"
  return "Invalid credentials", 401


@app.route("/run-diagnostic", methods=["POST"])
def run_diagnostic():
  host = request.form.get("host", "127.0.0.1")
  # Vulnerability 4: OS Command Injection via shell=True / os.popen
  output = os.popen(f"ping -n 1 {host}").read()
  return f"<pre>{output}</pre>"


if __name__ == "__main__":
  # Vulnerability 5: Debug mode enabled in app run
  app.run(host="0.0.0.0", port=5000, debug=True)