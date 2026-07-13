"""
+-----------------------------------------+
+           AUTOMATIC SCAN PAGE           +
+-----------------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Bryan Ng Kiat Ray (Lead Developer)
2. Teo Eu Jin (Lead Developer)
"""

import os
from database import db
from cuckoo import upload_file_to_cuckoo_automation, upload_url_to_cuckoo_automation
from scan import  upload_file_to_hybrid_analysis, upload_url_to_google_safebrowsing #, celery
from mail import send_email, send_phishing_notification, increment_or_create_counter
from malwarehashscan import query_malwarebazaar
from mail import download_all_emails, send_phishing_notification, send_email
import threading
import time
import datetime
import rules
from rules import heuristics_rules
import json
from pdf import create_automated_pdf, return_email_pdf
import ast
from models import Email, User
import queue
import threading
import time
import sys


email_data = {}

body_queue = queue.Queue()
url_queue = queue.Queue()
attachment_queue = queue.Queue()
pdf_queue = queue.Queue()


def producer(app):
    while True:
        print("producer is running")
        with app.app_context():
            try:
                emails = Email.query.filter_by(scan_status="pending").all()
                print("Emails: ", emails)
                for email in emails:
                    email_id = email.foldername
                    email_data[email_id] = {
                        "body_check": "bodyNotExists",
                        "url_check": "urlNotExists",
                        "attachment_check": "attachmentNotExists"
                    }
                    if os.path.isfile(f"./email/{email_id}/email.txt"):
                        email_data[email_id]["body_check"] = "bodyExists"
                        body_queue.put(email_id)
                    if os.path.isfile(f"./email/{email_id}/url.txt"):
                        email_data[email_id]["url_check"] = "urlExists"
                        url_queue.put(email_id)
                    attachments_dir = f"./email/{email_id}/attachments"
                    if os.path.isdir(attachments_dir):
                        # Check if there are any files in the directory
                        if any(os.path.isfile(os.path.join(attachments_dir, f)) for f in os.listdir(attachments_dir)):
                            email_data[email_id]["attachment_check"] = "attachmentExists"
                            attachment_queue.put(email_id)
                    email_data[email_id]["url_duration"] = None
                    email_data[email_id]["body_duration"] = None
                    email_data[email_id]["attachment_duration"] = None
                    pdf_queue.put(email_id)
                    email.scan_status = "completed"
                    db.session.commit()

            except Exception as e:
                print(f"An error occurred: {e}")
        time.sleep(60)  # Check for new emails every minute

def scan_email_body(app):
    print("scan_email_body is running")
    while True:
        try:
            print("body_queue: ",body_queue.qsize())
            email_id = body_queue.get()
            with app.app_context():
                if email_data[email_id]["body_check"] == "bodyExists":
                    time.start = time.time()
                    # Perform body scanning using heuristic rules
                    if os.path.isfile(f"./email/{email_id}/email.txt"):
                        with open(f"./email/{email_id}/email.txt", "r", encoding='utf-8') as f:
                            bodycontent = f.read()
                            bodycontent = json.loads(bodycontent)
                            to_recipients = bodycontent["toRecipients"];
                            cc_recipients = bodycontent["ccRecipients"];
                            bcc_recipients = bodycontent["bccRecipients"];
                            subject = bodycontent["subject"];
                            sender = bodycontent["from"]
                            bodycontent = bodycontent["body"]["content"]
                            emailcontent = [sender, subject, to_recipients, cc_recipients, bcc_recipients, bodycontent]

                            with open(f"./email/{email_id}/email.txt", "r", encoding='utf-8') as r:
                                body_content = r.read()
                                body_content = json.loads(body_content)
                                body_content = body_content["body"]["content"]
                                rules = heuristics_rules()
                                final_score, heuristics_detail = rules.bodyrules(bodycontent, sender, to_recipients, cc_recipients, bcc_recipients, email_id, body_content)
                            
                            email_data[email_id]["body"] = heuristics_detail[:]
                            email_data[email_id]["emailcontent"] = emailcontent
                            email_data[email_id]["total_points"] = final_score
                            email_data[email_id]["body_check"] = "bodyScanned"
                            time.end = time.time()
                            body_duration = time.end - time.start
                            email_data[email_id]["body_duration"] = body_duration
        except Exception as e:
            print(f"An error occurred at scan_email_body: {e}")
            time.sleep(5)


def scan_email_urls(app):
    print("scan_email_urls is running")
    while True:
        try:
            print("url_queue: ",url_queue.qsize())
            email_id = url_queue.get()
            with app.app_context():
                if email_data[email_id]["url_check"] == "urlExists":
                    time.start = time.time()
                    # Perform URL scanning
                    # Store results in email_data[email_id]['urls']
                    urlresult = []
                    if os.path.isfile(f"./email/{email_id}/url.txt"):
                        with open(f"./email/{email_id}/url.txt", "r") as f:

                            url_list = ast.literal_eval(f.read())
                            url_list = list(set(url_list))

                            
                            rules = heuristics_rules()
                            scores, final_results = rules.urlrules(url_list)
                            

                            email_data[email_id]["rule13results"] = final_results
                            email_data[email_id]["rule13score"] = scores

                            for url in url_list:
                                scan_result = upload_url_to_google_safebrowsing(url)
                                # cuckoo_result = None
                                cuckoo_result = upload_url_to_cuckoo_automation(url) # TEMPORARILY DISABLED
                                urlresult.append((url, scan_result, cuckoo_result))
                    email_data[email_id]["urls"] = urlresult
                    email_data[email_id]["url_check"] = "urlScanned"
                    time.end = time.time()
                    url_duration = time.end - time.start
                    email_data[email_id]["url_duration"] = url_duration
        except Exception as e:
            print(f"An error occurred at scan_emails_url: {e}")
        time.sleep(5)

def scan_email_attachments(app):
    print("scan_email_attachments is running")
    while True:
        try:
            email_id = attachment_queue.get()
            with app.app_context():
                if email_data[email_id]["attachment_check"] == "attachmentExists":
                    time.start = time.time()
                    # Perform attachment scanning
                    # Store results in email_data[email_id]['attachments']
                    attachmentresult = []
                    attachments_dir = f"./email/{email_id}/attachments"
                    for filename in os.listdir(attachments_dir):
                        filepath = os.path.join(attachments_dir, filename)
                        if os.path.isfile(filepath):
                            print("Scanning " + filename)
                            # Process attachments and apply rules...
                            malwarebaazar_result = query_malwarebazaar(filepath)
                            attachmentresult.append({
                                "filename": filename,
                                "malwarebaazar_result": malwarebaazar_result,
                                "cuckoo_result": None
                            })
                            if malwarebaazar_result is None:
                                hybrid_analysis_result = None#Temporarily disabled
                                cuckoo_result = upload_file_to_cuckoo_automation(filepath,filename)
                                attachmentresult[-1]["cuckoo_result"] = cuckoo_result
                                attachmentresult[-1]["hybrid_analysis_result"] = hybrid_analysis_result
                    email_data[email_id]["attachments"] = attachmentresult
                    email_data[email_id]["attachment_check"] = "attachmentScanned"
                    time.end = time.time()
                    attachment_duration = time.end - time.start
                    email_data[email_id]["attachment_duration"] = attachment_duration
        except Exception as e:
            print(f"An error occurred at scan_email_attachments: {e}")
        time.sleep(5)

def generate_pdf_report(app):
    print("generate_pdf_report is running")
    while True:
        try:
            email_id = pdf_queue.get()
            if (email_data[email_id]["body_check"] in ["bodyScanned", "bodyNotExists"]) and (email_data[email_id]["url_check"] in ["urlScanned", "urlNotExists"]) and (email_data[email_id]["attachment_check"] in ["attachmentScanned", "attachmentNotExists"]):
                time.start = time.time()
                with app.app_context():
                    final_score_13 = 0
                    datetime_string = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
                    scan_type = "Email"
                    emailcontent = email_data[email_id]['emailcontent'] if email_data[email_id]["body_check"] == "bodyScanned" else None
                    if emailcontent:
                        name = emailcontent[2][0]["emailAddress"]["name"]
                    else:
                        name = "Unknown"

                    final_results = email_data[email_id]["body"] if email_data[email_id]["body_check"] == "bodyScanned" else None
                    if email_data[email_id]["rule13results"]:
                        final_results += email_data[email_id]["rule13results"]                    
                    output_path = datetime_string + '_' + name + '.pdf'
                    final_score = email_data[email_id]['total_points'] if email_data[email_id]["body_check"] == "bodyScanned" else None
                    if email_data[email_id]["rule13score"]:
                        final_score_13 += email_data[email_id]["rule13score"]
                    urlresult = email_data[email_id]['urls'] if email_data[email_id]["url_check"] == "urlScanned" else None
                    attachmentresult = email_data[email_id]['attachments'] if email_data[email_id]["attachment_check"] == "attachmentScanned" else None
                    print("Final score: ",final_score)
                    result, filename = create_automated_pdf(scan_type, output_path, emailcontent, final_results, final_score, urlresult, attachmentresult, email_id)
                    time.end = time.time()
                    pdf_duration = time.end - time.start
                    email_data[email_id]["pdf_duration"] = pdf_duration

                if result == "Suspicious":
                    increment_or_create_counter(app, "suspicious", email_data[email_id]["url_duration"], email_data[email_id]["body_duration"], email_data[email_id]["attachment_duration"], email_data[email_id]["pdf_duration"])
                    return_email_pdf(email_id, emailcontent, filename)
                    send_phishing_notification(email_id, "suspicious", app)
                elif result == "Malicious":
                    increment_or_create_counter(app, "malicious", email_data[email_id]["url_duration"], email_data[email_id]["body_duration"], email_data[email_id]["attachment_duration"], email_data[email_id]["pdf_duration"])
                    return_email_pdf(email_id, emailcontent, filename)
                    send_phishing_notification(email_id, "malicious", app)
                else:
                    increment_or_create_counter(app, "clean", email_data[email_id]["url_duration"], email_data[email_id]["body_duration"], email_data[email_id]["attachment_duration"], email_data[email_id]["pdf_duration"])
                    send_email(email_id, app)
                del email_data[email_id]
            else:
                pdf_queue.put(email_id)
        except Exception as e:
            print(f"An error occurred at generate_pdf_report: {e}")
        time.sleep(10) 

def start_scanning(app):
    threading.Thread(target=download_all_emails, args=(app,), daemon=True).start()
    threading.Thread(target=producer, args=(app,), daemon=True).start()
    threading.Thread(target=scan_email_body, args=(app,), daemon=True).start()
    threading.Thread(target=scan_email_urls, args=(app,), daemon=True).start()
    threading.Thread(target=scan_email_attachments, args=(app,), daemon=True).start()
    threading.Thread(target=generate_pdf_report, args=(app,), daemon=True).start()

