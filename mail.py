"""
+-----------------------------------------+
+           EMAIL DOWNLOAD PAGE           +
+-----------------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Nikki Lim Jiaqi (Leader)
"""

import requests
import base64
import os
import time
import re
from urllib.parse import urlparse, urlunparse
from models import Email, Blacklist, Email_counter
from database import db
from flask import Flask
import concurrent.futures
import json
from dotenv import load_dotenv
from datetime import date
import uuid

load_dotenv()

client_id = os.getenv("CLIENT_ID")
client_value = os.getenv("CLIENT_VALUE")
userid = os.getenv("USER_ID")

def get_access_token():
    client_id = os.environ["CLIENT_ID"]
    client_value = os.environ["CLIENT_VALUE"]
    tenant_id = os.environ["AZURE_TENANT_ID"]
    endpoint = f"https://login.microsoftonline.com/{tenant_id}/oauth2/token"
    resource = "https://graph.microsoft.com"

    data = {
        'client_id': client_id,
        'client_secret': client_value,
        'resource': resource,
        'grant_type': grant_type
    }

    response = requests.post(endpoint, data=data)
    return response.json()["access_token"]

def get_headers():
    return {
        "Authorization": f"Bearer {get_access_token()}",
        "Content-Type": "application/json",
    }

def extract_urls(bodycontent):
    url_regex = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    found_urls = re.findall(url_regex, bodycontent)
    normalised_urls = set()
    for url in found_urls:
        url = url.rstrip('\\')
        if not urlparse(url).scheme:
            url = 'http://' + url
        parsed_url = urlparse(url)
        normalised = urlunparse(parsed_url._replace(path=parsed_url.path.rstrip('/'), scheme=parsed_url.scheme.lower(), netloc=parsed_url.netloc.lower()))
        normalised_urls.add(normalised)
    urls = str(list(normalised_urls))
    return urls


def download_all_emails(app):
    with app.app_context():
        while True: 
            endpoint = f"https://graph.microsoft.com/v1.0/users/{userid}/mailFolders/Inbox/messages?$top=1000"
            response = requests.get(endpoint, headers=get_headers())
            email_ids = [email.email_id for email in Email.query.all()] 
            if response.status_code == 200:
                emails = response.json()["value"]
                for email in emails:
                    email_id = email["id"]          
                    if email_id not in email_ids:
                        foldername = str(uuid.uuid4())      
                        new_email = Email(email_id=email_id, foldername=foldername)
                        db.session.add(new_email)
                        db.session.commit()
                        emailcontent = json.dumps(email)
                        os.makedirs("./email/" + foldername + "/attachments", exist_ok=True)
                        with open("./email/"+ foldername + "/email.txt", "w", encoding='utf-8') as f:
                            f.write(emailcontent)
                        email_text_endpoint = f"https://graph.microsoft.com/v1.0/users/{userid}/mailFolders/Inbox/messages/{email_id}"
                        email_text_headers = headers.copy() 
                        email_text_headers["Prefer"] = "outlook.body-content-type=\"text\""
                        email_text_response = requests.get(email_text_endpoint, headers=email_text_headers)
                        if email_text_response.status_code == 200:
                            email_text_content = email_text_response.json()["body"]["content"]
                            with open("./email/"+ foldername + "/email_text.txt", "w", encoding='utf-8') as f:
                                f.write(email_text_content)
                        print("email downloaded successfully")
                        bodycontent = json.dumps(email["body"])
                        with open("./email/"+ foldername + "/url.txt", "w") as f:
                            content = extract_urls(bodycontent)
                            f.write(content)
                    if email["hasAttachments"] == True:  
                        attachment_endpoint = f"https://graph.microsoft.com/v1.0/users/{userid}/mailFolders/Inbox/messages/{email_id}/attachments"
                        attachment_response = requests.get(attachment_endpoint, headers=get_headers())

                        if attachment_response.status_code == 200:
                            attachment_response = attachment_response.json()
                            attachment_response = attachment_response["value"]
                            for attachment in attachment_response:
                                contentbyte = attachment["contentBytes"]
                                with open("./email/" + foldername + "/attachments/" + attachment["name"], "wb") as f:
                                    filecontent = base64.b64decode(contentbyte)
                                    f.write(filecontent)
                                print("1 attachment downloaded successfully")
            time.sleep(5)

def send_email(foldername, app):
    with app.app_context():
        # blacklisted_email = [email.email for email in Blacklist.query.all()]
        with open(f"./email/{foldername}/email.txt", "r", encoding='utf-8') as f:
            bodycontent = json.load(f)
            sender = bodycontent["sender"]["emailAddress"]["address"]
            # if sender in blacklisted_email:
            #     print("Email not sent. The sender is blacklisted.")
            #     return
            # else:
            to_recipients = bodycontent["toRecipients"]
            to_recipients = [{"emailAddress": {"address": recipient["emailAddress"]["address"]}} for recipient in to_recipients]
            content = bodycontent["body"]["content"]
            subject = bodycontent["subject"]
            message = {
                "subject": subject + "[sender: " + sender + "]",
                "body": {
                    "contentType": "HTML",
                    "content": content
                },
                "toRecipients": to_recipients
            }
            cc_recipients = bodycontent["ccRecipients"]
            if cc_recipients != []:
                cc_recipients = [{"emailAddress": {"address": recipient["emailAddress"]["address"]}} for recipient in cc_recipients]
                message["ccRecipients"] = cc_recipients
            if bodycontent["hasAttachments"] == True:
                attachments = os.listdir(f"./email/{foldername}/attachments")
                attachment_list = []
                for attachment in attachments:
                    with open(f"./email/{foldername}/attachments/{attachment}", "rb") as file:
                        content_bytes = base64.b64encode(file.read()).decode('utf-8')
                        attachment_list.append({
                            "@odata.type": "#microsoft.graph.fileAttachment",
                            "name": attachment,
                            "contentType": "application/octet-stream",
                            "contentBytes": content_bytes
                        })
                message["attachments"] = attachment_list

            endpoint = f"https://graph.microsoft.com/v1.0/users/{userid}/sendMail"
            request_body = {"message": message, "saveToSentItems": "true"}
            response = requests.post(endpoint, json=request_body, headers=get_headers())
            if response.status_code == 202:
                print("Email sent successfully with attachments.")
            else:
                print(f"Failed to send email: {response.text}")

def send_phishing_notification(foldername, results, app):
    with app.app_context():
        with open(f"./email/{foldername}/email.txt", "r", encoding='utf-8') as f:
            bodycontent = json.load(f)
            # blacklisted_email = [email.email for email in Blacklist.query.all()]
            sender = bodycontent["sender"]["emailAddress"]["address"]
            # if sender not in blacklisted_email:
            #     new_blacklist = Blacklist(email=sender)
            #     db.session.add(new_blacklist)
            #     db.session.commit()
            # else:
            #     print(f"sender: {sender} is already blocked")
            to_recipients = bodycontent["toRecipients"]
            to_recipients = [{"emailAddress": {"address": recipient["emailAddress"]["address"]}} for recipient in to_recipients]
            content = f"""
            <p>Dear User,</p>
            <p>Our security systems have identified an email in your inbox that appears to be <b>{results}</b>.</p>
            <p>Please do not interact with this email. For your safety, avoid opening any attachments or clicking on any links it may contain. If you believe this email has been marked incorrectly, please contact our IT team immediately for further assistance.</p>
            <p>Thank you for your attention to this matter.</p>
            <p>Warmest Regards,<br>unphished</p>
            """
            message = {
                "subject": "Automated Message: Phishing Detected",
                "body": {
                    "contentType": "HTML",
                    "content": content
                },
                "toRecipients": to_recipients
            }
            cc_recipients = bodycontent["ccRecipients"]
            if cc_recipients != []:
                cc_recipients = [{"emailAddress": {"address": recipient["emailAddress"]["address"]}} for recipient in cc_recipients]
                message.append({"ccRecipients": cc_recipients})
            with open(f"./send_mail/{foldername}.pdf", "rb") as file:
                content_bytes = base64.b64encode(file.read()).decode('utf-8')
                attachment = ({
                    "@odata.type": "#microsoft.graph.fileAttachment",
                    "name": "original email.pdf",
                    "contentType": "application/pdf",
                    "contentBytes": content_bytes
                })
            message["attachments"] = [attachment]
        endpoint = f"https://graph.microsoft.com/v1.0/users/{userid}/sendMail"
        request_body = {"message": message, "saveToSentItems": "true"}

        response = requests.post(endpoint, json=request_body, headers=get_headers())
        if response.status_code == 202:
            print("Phishing notification sent.")
        else:
            print(f"Failed to send phihsing notification: {response.text}")


def increment_or_create_counter(app, result, url_duration, body_duration, attachment_duration, pdf_duration):
    with app.app_context():
        today = date.today()
        counter = Email_counter.query.filter_by(date=today).first()
        
        if not counter:
            counter = Email_counter(date=today, malicious=0, suspicious=0, clean=0, url_count=0, body_count=0, attachment_count=0, pdf_count=0, url_duration=0, body_duration=0, attachment_duration=0, pdf_duration=0)
            db.session.add(counter)
        
        if result == 'malicious':
            counter.malicious += 1
        elif result == 'suspicious':
            counter.suspicious += 1
        else: 
            counter.clean += 1
            
        if url_duration:
            counter.url_count += 1
            counter.url_duration += url_duration  # Increment existing url_duration
        if body_duration:
            counter.body_count += 1
            counter.body_duration += body_duration  # Increment existing body_duration
        if attachment_duration:
            counter.attachment_count += 1
            counter.attachment_duration += attachment_duration  # Increment existing attachment_duration
        if pdf_duration:
            counter.pdf_count += 1
            counter.pdf_duration += pdf_duration  # Increment existing pdf_duration
        
        db.session.commit()
