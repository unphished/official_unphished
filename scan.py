"""
+-----------------------------------------------+
+           GOOGLE SAFE BROWSING PAGE           +
+-----------------------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Teo Eu Jin (Lead Developer)
"""

import time, requests
import os
import json
import hashlib
import base64


# @celery.task(bind=True)
def upload_file_to_hybrid_analysis(file_path):
    # self.update_state(state='PROGRESS', meta={'progress': 20})
    # logger.info("Uploading file to Hybrid Analysis...")
    headers = {
        'api-key': os.environ["HYBRID_ANALYSIS_API_KEY"],
        'User-Agent': 'Falcon',
    }

    data = {
        'environment_id': 160,
    }

    url = 'https://www.hybrid-analysis.com/api/v2/submit/file'

    with open(file_path, 'rb') as file:
        files = {'file': file}
        try:
            response = requests.post(url, headers=headers, files=files, data=data, timeout=10)  # Send a POST request to the API
        except requests.Timeout:
            print("Request timed out")
            # Handle timeout exception
        except ConnectionError:
            print("Connection error")

    # Initialize a timeout mechanism
    start_time = time.time()
    timeout = 120  # Maximum wait time in seconds (e.g., 5 minutes)
    max_retries = 10  # Maximum number of retries
    retries = 0

    while response.status_code != 201 and (time.time() - start_time) < timeout and retries < max_retries:
        try:
            time.sleep(5)  # Wait for 5 seconds before retrying
            response = requests.get(url, headers=headers, timeout=10)
            retries += 1
        except requests.Timeout:
            print("Request timed out during status check")
            return None
    

    # logger.info("File uploaded successfully.")
    job_id = response.json()['job_id']
    # self.update_state(state='PROGRESS', meta={'progress': 70})
    url = f'https://www.hybrid-analysis.com/api/v2/report/{job_id}/summary'
    response = requests.get(url, headers=headers)
    report = response.json()

    related_ids = report.get('related_id', [])
    # logger.info(related_ids)

    if related_ids:
        reports = []
        for related_id in related_ids:
            url = f'https://www.hybrid-analysis.com/api/v2/report/{related_id}/summary'
            # logger.info("Smaller files detected.")
            response = requests.get(url, headers=headers)
            report = response.json()
            reports.append(report)
        # self.update_state(state='PROGRESS', meta={'progress': 100})
        return reports
    else:
        return report

def upload_url_to_google_safebrowsing(url_to_check):
    api_key = os.environ["GOOGLE_SAFE_BROWSING_API_KEY"]
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

    payload = {
        "client": {
            "clientId": "unphished",
            "clientVersion": "1.5.2"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url_to_check}]
        }
    }

    headers = {
        'Content-Type': 'application/json'
    }

    response = requests.post(url, headers=headers, data=json.dumps(payload))
    if response.status_code == 200:
        return response.json()
    else:
        return None