"""
+---------------------------------+
+           MODELS PAGE           +
+---------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Teo Eu Jin (Lead Developer)
"""

from database import db
from sqlalchemy import text
from datetime import date

class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False) 
    role = db.Column(db.String(50), default='user', nullable=False)

class Email(db.Model):
    __tablename__ = 'emails'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    email_id = db.Column(db.String(255), unique=True, nullable=False)
    scan_status = db.Column(db.Enum('pending', 'completed', name='scan_statuses'), default='pending', nullable=False)
    foldername = db.Column(db.String(255), unique=True, nullable=False)

class Blacklist(db.Model):
    __tablename__ = 'blacklist'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    email = db.Column(db.String(255), unique=True, nullable=False)

class Email_counter(db.Model):
    __tablename__ = 'email_counter'
    date = db.Column(db.Date, primary_key=True, default=date.today, nullable=False)
    malicious = db.Column(db.Integer, default=0, nullable=False)
    suspicious = db.Column(db.Integer, default=0, nullable=False)
    clean = db.Column(db.Integer, default=0, nullable=False)
    url_count = db.Column(db.Integer, default=0, nullable=False)
    body_count = db.Column(db.Integer, default=0, nullable=False)
    attachment_count = db.Column(db.Integer, default=0, nullable=False)
    pdf_count = db.Column(db.Integer, default=0, nullable=False)
    url_duration = db.Column(db.Integer, default=0, nullable=False)
    body_duration = db.Column(db.Integer, default=0, nullable=False)
    attachment_duration = db.Column(db.Integer, default=0, nullable=False)
    pdf_duration = db.Column(db.Integer, default=0, nullable=False)

class tips(db.Model):
    __tablename__ = 'tips'
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    content = db.Column(db.Text, nullable=False)
