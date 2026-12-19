"""Synthetic seed data. Every person, number and account here is invented."""

import hashlib
import sqlite3
from pathlib import Path


def md5(text: str) -> str:
    # Deliberately weak: unsalted MD5 is a training target, never use it for real passwords.
    return hashlib.md5(text.encode()).hexdigest()


USERS = [
    # id, username, password, role, full_name, phone, bvn, bank_account
    (1, "admin", "admin123", "admin", "Site Administrator", "08000000000", "00000000000", "0000000000"),
    (2, "ada", "password1", "customer", "Ada Nwankwo", "08031234501", "22100000001", "0123456701"),
    (3, "tunde", "tunde2020", "customer", "Tunde Bakare", "08031234502", "22100000002", "0123456702"),
    (4, "aisha", "Aisha@123", "customer", "Aisha Yusuf", "08031234503", "22100000003", "0123456703"),
    (5, "emeka", "emeka!pass", "customer", "Emeka Obi", "08031234504", "22100000004", "0123456704"),
]

LOANS = [
    # id, user_id, amount, interest_rate, term_months, status, purpose
    (101, 2, 150000, 24, 6, "active", "Smartphone purchase"),
    (102, 2, 80000, 24, 3, "repaid", "School fees"),
    (103, 3, 250000, 24, 12, "active", "Business stock"),
    (104, 4, 60000, 24, 3, "pending", "Rent top-up"),
    (105, 5, 400000, 24, 12, "active", "Tricycle purchase"),
]

HELP_ARTICLES = [
    ("How do I repay my loan?", "Repay from the dashboard using your linked bank account."),
    ("Why was my application declined?", "Applications are assessed on affordability and verification."),
    ("How do I change my bank details?", "Go to Profile and update your payout account."),
    ("Is my phone locked if I miss a payment?", "Device-financed phones may be restricted until arrears are cleared."),
]


def create_database(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_md5 TEXT, role TEXT,
                            full_name TEXT, phone TEXT, bvn TEXT, bank_account TEXT);
        CREATE TABLE loans (id INTEGER PRIMARY KEY, user_id INTEGER, amount INTEGER, interest_rate REAL,
                            term_months INTEGER, status TEXT, purpose TEXT);
        CREATE TABLE help (title TEXT, body TEXT);
        CREATE TABLE documents (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, filename TEXT);
        """
    )
    db.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
                   [(u[0], u[1], md5(u[2]), *u[3:]) for u in USERS])
    db.executemany("INSERT INTO loans VALUES (?,?,?,?,?,?,?)", LOANS)
    db.executemany("INSERT INTO help VALUES (?,?)", HELP_ARTICLES)
    db.commit()
    db.close()
