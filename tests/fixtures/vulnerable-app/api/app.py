"""App de ejemplo con fallos a propósito (para probar repo-guardian)."""
import hashlib
import sqlite3
import subprocess

import requests

DB_PASSWORD = "Sup3rS3cret!2024"  # fallo: secreto en el código


def find_user(username):
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")  # fallo: inyección SQL
    return cur.fetchone()


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True)  # fallo: inyección de comandos


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # fallo: hash débil


def fetch(url):
    return requests.get(url, verify=False)  # fallo: TLS desactivado
