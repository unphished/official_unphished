"""
+--------------------------------------------+
+           HERURISTICS RULES PAGE           +
+--------------------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Seow Wee Yee Vivienne (Assistant Leader)
2. Bryan Ng Kiat Ray (Lead Developer)
3. Teo Eu Jin (Lead Developer)
4. Shawn Tan Zhi Xian (Quality Assurance)

Refer to the Phishing Documentation for further explanation.
"""

import re
import os
import csv
import ast
import json
import magic
import requests 
import mimetypes
import dns.resolver
from textblob import TextBlob
from dotenv import load_dotenv
from urllib.parse import urlparse
from difflib import SequenceMatcher
from spellchecker import SpellChecker

load_dotenv()

class heuristics_rules:
    def __init__(self):
        self.final_score = 0
        self.heuristics_detail = []
        self.critical = 40;
        self.severe = 15;
        self.suspicious = 5;
        self.potential = 2;
        self.none = 0;

    def output(self, answer, points, results, rule):
        # Defining Results
        if results == 40:
            results = "Critical"
        elif results == 15:
            results = "Severe"
        elif results == 5:
            results = "Suspicious"
        elif results == 2:
            results = "Potential"
        elif results == 0:
            results = "None"

        self.heuristics_detail.append({
            rule: {
                "answer": answer,
                "results": results,
                "points": points
            }
        });
    
        # print({rule: {
        #         "answer": answer,
        #         "results": results,
        #         "points": points
        #     }})

    def attachment_count(self, email_id):
        attachment_length = len(os.listdir(f'./email/{email_id}/attachments'));
        return attachment_length;

    # The Retrieval of List of Attachments from the email.
    def print_attachments(self, email_id):
        attachments = os.listdir(f'./email/{email_id}/attachments')
        return attachments;

    def similar(self, a, b):
        return SequenceMatcher(None, a, b).ratio();

    def get_mime_types(self, filename):
        mime_types = []
        with open(filename, 'r') as csvfile:
            reader = csv.reader(csvfile)
            # Skip the header row
            next(reader)
            
            for row in reader:
                mime_types.append(row[1])
        return mime_types

    """
    +-----------------------------------------------+
    |       RULE #1: SENSE OF URGENCY/THREATS       |
    +-----------------------------------------------+
    """
    def sense_of_urgency_threats(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "1";
        urgency_keywords = ["urgent", "immediate", "action required", "important", "final notice", "last chance", "limited time", "critical", "emergency", "confirm", "respond now", "account suspended", "account locked", "security alert", "unusual activity", "breach", "failure to", "deadline", "compromised", "risk", "penalty", "warning", "required", "essential", "time-sensitive", "time sensitive", "deactivate", "mandatory", "review immediately", "act now", "immediately", "suspension", "as soon as possible", "do not delay", "respond immediately", "take action", "within 24 hours", "within 48 hours", "within 72 hours"];
        keywords_found = [];

        # Phrase Filter
        for keyword in urgency_keywords:
            if keyword in body_content.lower():
                keywords_found.append(keyword);
        
        # The results of the urgency phrases will be displayed in the output. 
        if len(keywords_found) > 0:
            points.append(f"The email contains the word(s) that dictate a sense of urgency.");
            answer = f"{', '.join(keywords_found)}"
            results = self.potential;

            if len(keywords_found) >= 5:
                results = self.severe;

            elif len(keywords_found) >= 3:
                results = self.suspicious;
        else:
            results = self.none;

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;
    
    """
    +-----------------------------------------+
    |       RULE #2: SENTIMENT ANALYSIS       |
    +-----------------------------------------+
    """
    def sentiment_analysis(self, body_content):
    # Defining Variables
        answer = "";
        points = [];
        rule = "2";
        
        # Usage of Sentiment Analysis
        sentiment_score = TextBlob(body_content).sentiment.polarity;
        
        # The Sentiment Score ranges from -1 to 1, with -1 being the most negative and 1 being the most positive.
            # A score of 0 to 0.25 is considered neutral, with a hint of negativity.
        print(sentiment_score)
        if -1 < sentiment_score < 0.25:
            points.append(f"The Sentiment Analysis of the email content is negative.");
            answer = f"{round(sentiment_score, 3)}";
            
            if sentiment_score >= 0.1:
                results = self.suspicious;
            else:
                results = self.severe;
        
        # If the sentiment score is positive and no urgency/threats are detected, the email is considered safe.
        elif sentiment_score >= 0:
            results = self.none;

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;
        return;
    
    """
    +--------------------------------------------------+
    |       RULE #3: SENDER EMAIL NOT LEGITIMATE       |
    +--------------------------------------------------+
    """
    def sender_email_not_legitimate(self, email):
        # Defining Variables
        answer = "";
        points = [];
        rule = "3";
            # GitHub repositories of email address checkers
        urls = [
            "https://raw.githubusercontent.com/ivolo/disposable-email-domains/master/index.json",
            "https://raw.githubusercontent.com/MattKetmo/EmailChecker/master/res/DisposableEmails.json",
            "https://raw.githubusercontent.com/fgribreau/mailchecker/master/list.json"
            # Add on Disposal Domains lists
        ];
        disposable_domains = set();
        email = email["emailAddress"]['address'];
        domain = email.split("@")[-1];

        # Fetching Data from URLs
        for url in urls:
            response = requests.get(url);
            if response.status_code == 200:
                data = response.json();
                disposable_domains.update(data);

        # Checking the Domain of Sender's Email Address
        if domain in disposable_domains: 
            results = self.critical;
            answer = f"{email}";
            points.append("The sender's email was detected to be from a diposal domain.");
        else:
            results = self.none;

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;
    
    """
    +------------------------------------------------------------+
    |       RULE #4: MORE THAN/EQUAL TO 5 EMAIL RECIPIENTS       |
    +------------------------------------------------------------+
    """
    def count_email_addresses(self, to, cc, bcc):
        # Defining Variables
        answer = "";
        points = [];
        rule = "4";

        total_recipients = len(to) + len(cc) + len(bcc);

        if total_recipients >= 5:
            points.append(f"There has been excessive recipients found.");
            answer = f"Total recipients [{total_recipients}], To recipients [{len(to)}], CC recipients [{len(cc)}], BCC recipients [{len(bcc)}]";
            results = self.potential;

        else:
            results = self.none;
        
        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;
    
    """
    +-----------------------------------------------+
    |       RULE #5: EXCESSIVE CAPITALISATION       |
    +-----------------------------------------------+
    """
    def excessive_capitalization(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "5";
        alpha_chars = re.sub(r'[^a-zA-Z]', '', body_content);
        results = self.none;
        
        # Finding the Number of Uppercase Characters
        uppercase_chars = re.sub(r'[^A-Z]', '', body_content);
        
        if len(uppercase_chars) > 0:  # Avoid division by zero error.
            # Finding the Percentage of Uppercase Characters
            uppercase_percentage = len(uppercase_chars) / len(alpha_chars) * 100;

            # If the percentage of uppercase characters is more than 40%, the email is considered suspicious.
            if uppercase_percentage > 25: 
                points.append(f"There is a high percentage of uppercase characters in the email content.");
                results = self.suspicious;
                answer = f"{uppercase_percentage:.3}%";
            
            # If the percentage of uppercase characters is more than 40%, the email is considered suspicious.
            elif uppercase_percentage > 15: 
                points.append(f"There is a high percentage of uppercase characters in the email content.");
                results = self.potential;
                answer = f"{uppercase_percentage:.3}%";
            else: 
                results = self.none;
            
        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;

    """
    +----------------------------------------+
    |       RULE #6: SPELLING ERROR(S)       |
    +----------------------------------------+
    """
    def misspelled_words(self, body_content):
        # Defining Variables
        spell = SpellChecker()
        count = 0
        # body_content = re.sub(r'[\u0080-\u00FF]', '', body_content)
        
        # Loading Dictionary
        spell.word_frequency.load_text_file('./stored_data/dictionary/Oxford English Dictionary.txt')
        spell.word_frequency.load_text_file('./stored_data/dictionary/words_alpha.txt')

        # Loading additional words into the dictionary
        spell.word_frequency.load_words(["unphished", "inbox", "dear", "pdf"]);

        misspelled_words = list(spell.unknown(body_content.split()));
        
        answer = "";
        points = [];
        rule = "6";
        results = self.none;

        for word in misspelled_words:
            if (word.isalpha()):
                if answer == "":
                    answer += f"{word} [{spell.correction(word)}]";
                    count += 1;
                else:
                    answer += f", {word} [{spell.correction(word)}]";
                    count += 1;

        if len(misspelled_words) > 0:
            points.append(f"There are misspelled words detected. ({count} words)");
        
        # Printing Output
        if count > 0:
            if count >= 10:
                results = self.severe
            elif count >= 6:
                results = self.suspicious
            elif count >= 4:
                results = self.potential;
            
            self.output(answer, points, results, rule);
        else:
            results = self.none;
        
        self.final_score += results;
    
    """
    +----------------------------------+
    |       RULE #7: WHITE TEXT        |
    +----------------------------------+
    """
    def find_white_text(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "7";
        results = self.none;
        white_codes = ["fff", "ffffff", "white", "255,255,255"];

        # Phrase Filter
        for code in white_codes:
            if code in body_content.lower():
                points.append("White Text has been identified.")
                results = self.critical;
                break

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);

        self.final_score += results;
    
    """
    +----------------------------------------+
    |       RULE #11: ATTACHMENT(S) ONLY      |
    +----------------------------------------+
    """
    def images_only(self, body_content, email_id):
        # Defining Variables
        answer = "";
        points = [];
        rule = "11";
        
        # Counting the Number of Attachments in the Email
        a_count = self.attachment_count(email_id);

        # Counting the Number of Wrods in the Email
        words = body_content.split()
        words_count = len(words);

        if a_count > 0 and words_count == 0:
            points.append("The email only contains attachment(s).");
            results = self.severe;
        
        elif a_count > 0 and words_count < 10:
            results = self.suspicious;
            points.append("The email contains attachment(s) with minimal text.");
            answer = words_count;
        
        else: 
            results = self.none;
        
        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);

        self.final_score += results;

    """
    +----------------------------------------------------------------------+
    |       RULE #12: REFERENCES TO LEGITIMATE ORGANISATIONS (EMAIL)       |
    +----------------------------------------------------------------------+
    """
    def email_references_to_legitimate_organisations(self, sender):
        # Defining Variables
        answer = "";
        points = [];
        rule = "12";
        all_domains = [];
        possible_domains = [];
        check = False
        check2 = False

        with open('./stored_data/org.txt', 'r') as file:
            data = json.load(file)
            for org in data:
                email_domain = org["email_domain"]
                if isinstance(email_domain, list):
                    all_domains.extend(email_domain)
                elif email_domain != "nil":
                    all_domains.append(email_domain)
        
        # Email Sender's Address Checker
        sender = sender['emailAddress']['address']
        sender_domain = sender.split('@')[1]

        possible_domains = [];
        
        # If goverment website
        if sender_domain[-3:] != ".sg":
            for domain in all_domains:
                # Legitimate organisation
                if sender_domain == domain:
                    results = self.none;
                    break

                similiarity_percentage = self.similar(sender_domain, domain)

                # print(f"{sender_domain} | {domain} | {similiarity_percentage}")
                
                # Similarity between sender domain & all domains
                if similiarity_percentage == 100:
                    results = self.none;
                elif similiarity_percentage >= 0.6:
                    possible_domains.append(domain);

                    if similiarity_percentage >= 0.8: 
                        results = self.severe;
                        check = True;
                    else:
                        check2 = True;
                        results = self.potential;
                else:
                    results = self.none;

        else:
            results = self.none;
        
        if len(possible_domains) > 0:
            points.append(f"The domain of the sender's email is not legitimate, likely a phishing domain.")
            answer = f"Sender: {sender}" 
            answer += f", Possible Phishing Domains: {', '.join(possible_domains)}";

            if check: 
                results = self.severe;
            elif check2:
                results = self.potential;

            self.output(answer, points, results, rule);
        
        if check:
            self.final_score += self.severe;
        elif check2:
            self.final_score += self.potential;
        else:
            self.final_score += results;

    """
    +------------------------------------------+
    |       RULE #14: SUSPICIOUS PHRASES       |
    +------------------------------------------+
    """
    def suspicious_phrases(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "14";

        phrases = [];
        body_content = body_content.lower();

        # Suspicious Phrases List
        with open('./stored_data/list.txt', 'r') as file:
            list = file.read().splitlines()

        for phrase in list:
            if phrase in body_content:
                phrases.append(phrase);

        if len(phrases) > 0:
            points.append(f"There are suspicious phrases found within the email.");
            answer = f"{', '.join(phrases)}";
            
            
            if len(phrases) >= 5:
                results = self.severe;
            elif len(phrases) >= 3:
                results = self.suspicious;
            else:
                results = self.potential;
        
        else:
            results = self.none;
        
        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;

    """
    +-------------------------------------------+
    |       RULE #15: SUSPICIOUS EXTENSIONS      |
    +-------------------------------------------+
    """
    def suspicious_extensions(self, emailid):
        attachments = self.print_attachments(emailid)

        suspicious_extensions = [".hta", ".inf", ".jar", ".js", ".macbinary", ".mrc", ".bin", ".cert", ".crt", ".airapp", ".fxp", ".apk", ".mpkg", ".seed", ".chm", ".hlp", ".applescript", ".pyc", ".csh", ".photoshop", ".ins", ".exe", ".msi", ".pkg", ".pyo", ".sh", ".xap", ".spr", ".ms", ".com", ".isu", ".url", ".msc", ".vdo", ".isvideo", ".exec"]

        filename = "./stored_data/application.csv"
        mime_types = self.get_mime_types(filename)

        check2 = False
        for attachment in attachments:
            answer = ""
            points = []
            rule = "15"    
            check = False
            results = self.none

            # file_magic = magic.from_file(rf"./email/{emailid}/attachments/{attachment}", mime=True);
            file_name, file_extension = os.path.splitext(f"./email/{emailid}/attachments/{attachment}")
            # print(file_extension)
            mime_type = mimetypes.types_map.get(file_extension)
        
            for mime in mime_types:
                if mime_type == mime:
                    points.append(f"The attachment has the {file_extension} extension");
                    answer = f"{attachment}";
                    results = self.none;

                    check = True;
                    
                    for suspicious_extension in suspicious_extensions:
                        if file_extension == suspicious_extension:
                            results = self.severe;
                            check2 = True;
                            break;
                    break;
            
            if check and mime_type not in mime_types:
                points.append(f"The attachment has a unknown extension.");
                answer = f"{attachment}";
                results = self.severe;
                check2 = True;
            
            if results != self.none:
                self.output(answer, points, results, rule);
        
        if check2 == True:
            self.final_score += self.severe;
        else:
            self.final_score += self.none;
        
    """
    +--------------------------------------------------------+
    |       RULE #16: WRONG EXTENSION OF ATTACHMENT(S)       |
    +--------------------------------------------------------+
    """
    def unmatched_extensions(self, emailid):
        attachments = self.print_attachments(emailid)

        check = False
        for attachment in attachments:
            answer = ""
            points = []
            rule = "16"

            # extract extension
            _, file_extension = os.path.splitext(f'./email/test/attachments/{attachment}')
            extension_to_mimetype = None
            mime_type, _ = mimetypes.guess_type('example' + file_extension)

            # Check if a MIME type was found
            if mime_type:
                extension_to_mimetype = mime_type
            else:
                # Handle cases where no MIME type is found
                extension_to_mimetype = 'Unknown MIME Type'

            # extract mime type
            file_magic = magic.from_file(rf"./email/{emailid}/attachments/{attachment}", mime=True);
            # file_name, file_extension = os.path.splitext(f"./email/{emailid}/attachments/{attachment}")
            # print(file_extension)
            # mime_type = mimetypes.types_map.get(file_extension)
        
            if file_magic != extension_to_mimetype:
                points.append(f"The file does not have the labelled extension.")
                answer = f"File: {extension_to_mimetype}, Actual Extension: {file_magic}";
                results = self.severe
                check = True;
                
                self.output(answer, points, results, rule);
            else:
                results = self.none;

        if check == True:
            self.final_score += self.critical;
        else:
            self.final_score += self.none;
    
    """
    +-----------------------------------------------+
    |       RULE #17: ZERO WIDTH CHARACTERS           |
    +-----------------------------------------------+
    """
    def find_zero_width_characters(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "17";
        zero_width_chars = set();
        zero_width_codes = ["0x200B", "0x200C", "0x200D", "0x2060", "0xFEFF"]

        # Getting the Unicode Characters of the Email Body Content 
        for char in body_content:
            char_code = ord(char)
            if char_code in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
                zero_width_chars.add(char_code)  # Add the Unicode code point

        for chars in zero_width_codes:
            if chars in body_content:
                zero_width_chars.add(char_code)  # Add the  code point

        # Convert the set of code points to a list of strings representing each code point
        zero_width_chars = [f"U+{code_point:04X}" for code_point in zero_width_chars]

        # Join the list into a single string to print or use elsewhere
        zero_width_chars_str = ', '.join(zero_width_chars)
        # print(zero_width_chars_str)
        
        # If there are zero-width characters found, the email is considered suspicious.
        if len(zero_width_chars) > 0:
            answer = f"{', '.join(zero_width_chars)}";
            points.append(f"There are zero-width characters are found within the email.");
            results = self.critical;
        else:
            results = self.none;

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);
        
        self.final_score += results;
    
    """
    +-------------------------------------------------+
    |       RULE #8: EXCESSIVE  (128 ONWARDS)  |
    +-------------------------------------------------+
    """
    def check_for_excessive_unicode(self, body_content):
        # Defining Variables
        answer = "";
        points = [];
        rule = "8";
        results = self.none;

        # Getting the Percentage of Unicode Characters of the Email Body Content 
        total_chars = len(body_content)

        if total_chars > 0:
            sum_of_unicode_chars = sum(1 for char in body_content if 128 <= ord(char))
            unicode_percentage = (sum_of_unicode_chars / total_chars) * 100;
            unique_unicode_chars = {char for char in body_content if 128 <= ord(char)}
            unique_unicode_chars_list = list(unique_unicode_chars)

            if unicode_percentage > 0:
                points.append(f"There are Unicode characters found within the email content.");
                answer = f"Percentage: {unicode_percentage:.3}%, Characters: {', '.join(unique_unicode_chars_list)}";
            
                if unicode_percentage >= 5:
                    results = self.severe;
            
            else:
                results = self.none;

        # Printing Output
        if results != self.none: 
            self.output(answer, points, results, rule);

        self.final_score += results;

    """
    +-----------------------------------------+
    |       RULE #18: IP REPUTATION           |
    +-----------------------------------------+
    """    
    
    def bodyrules(self, bodycontent, sender, to_recipients, cc_recipients, bcc_recipients, email_id, body_content):
        self.sense_of_urgency_threats(body_content)
        self.sentiment_analysis(body_content)
        self.sender_email_not_legitimate(sender)
        self.count_email_addresses(to_recipients, cc_recipients, bcc_recipients)
        self.excessive_capitalization(body_content)
        self.misspelled_words(body_content)
        self.find_white_text(bodycontent)
        self.images_only(bodycontent, email_id)
        self.email_references_to_legitimate_organisations(sender)
        self.suspicious_phrases(body_content)
        self.suspicious_extensions(email_id)
        self.unmatched_extensions(email_id)
        self.find_zero_width_characters(bodycontent)
        self.check_for_excessive_unicode(bodycontent)
        # self.ipqs_proxy_detection(os.getenv("IPQS_API_KEY"), sender)

        return self.final_score, self.heuristics_detail
    
    """
    +---------------------------------------+
    |       RULE #9: UNSHORTEN LINK         |
    +---------------------------------------+
    """
    def clean(self, url):
        return url.replace('/', '').replace(':', '');

    def unshorten_url(self, url_list):
        updated_url_list = []  # List to store unshortened URLs
        
        for url in url_list:
            points = []  # Reset points for each URL
            original_url = url  # Store the original URL
            results = self.none
            answer = ""
            rule = "9"

            # Function to check both HTTPS and HTTP
            def check_https_http(url):
                # Try HTTPS first
                https_url = 'https://' + url if not url.startswith(('http://', 'https://')) else url

                try:
                    response = requests.head(https_url, allow_redirects=True, timeout=5)
                    if response.url.startswith('https://'):
                        return response.url  # HTTPS is supported and confirmed
                except requests.RequestException:
                    pass  # Ignore exceptions and try HTTP below

                # Fallback to HTTP if HTTPS fails or redirects to HTTP
                http_url = 'http://' + url if not url.startswith('http://') else url
                try:
                    response = requests.head(http_url, allow_redirects=True, timeout=5)
                    return response.url
                except requests.RequestException as e:
                    return f"There is an error faced due to the link either being a fake link, or facing a connection lost."  # Return error message if both HTTPS and HTTP requests fail

            # Use the check_https_http function to get the unshortened URL
            unshortened_url = check_https_http(url)
            
            if not unshortened_url.startswith("Error:"):
                
                # Link can be unshortened
                if unshortened_url != original_url:
                    points.append(f"Unshortened URL: {unshortened_url}")
                    answer = original_url
                    updated_url_list.append(unshortened_url)
                
                # Link cannot be unshortened (original)
                else:
                    points.append(f"Original URL: {original_url}")
                    updated_url_list.append(original_url)
            
            # Error message
            else:
                points.append(unshortened_url)
                updated_url_list.append(original_url)  # Add original URL in case of error
                answer = original_url

            self.output(answer, points, results, rule)
        
        return updated_url_list;

    """
    +--------------------------------------+
    |       RULE #10: INSECURE LINK        |
    +--------------------------------------+
    """
    def insecure_link(self, url_list):
        insecure_list = []
        results = self.none

        updated_url_list = self.unshorten_url(url_list)
        
        def is_https(url):
            parsed_url = urlparse(url)
            return parsed_url.scheme == 'https'
        
        for url in updated_url_list:
            answer = "";
            points = []
            rule = "10"
            
            if is_https(url):
                results = self.none;
            else: 
                points.append(f"The link is not secure with HTTP.")
                # results = potential
                insecure_list.append(url)
                results = self.severe

                answer = f"{url}";
                self.output(answer, points, results, rule)
        
        if len(insecure_list) > 0:
            results = self.severe
        else:
            results = self.none
        
        self.final_score += results
        return insecure_list;

    """
    +----------------------------------------------------------------------+
    |       RULE #13: REFERENCES TO LEGITIMATE ORGANISATIONS (LINK)        |
    +----------------------------------------------------------------------+
    """
    def link_references_to_legitimate_organisations(self, url_list):
        all_websites = []
        check = False

        insecure_list = self.insecure_link(url_list)

        with open('./stored_data/org.txt', 'r') as file:
            data = json.load(file)
            for org in data:
                website = org["website"]
                if isinstance(website, list):
                    all_websites.extend(website)
                elif website != "nil":
                    all_websites.append(website)

        similar_domains = []  # Initialize outside the loops to collect all similar domains

        results = self.none  # Initialize results as None for each URL
        for url in insecure_list:
            points = []
            rule = "13"
            answer = ""
            results = self.none
            for site in all_websites:
                clean_site = self.clean(site)
                clean_url = self.clean(url)
                similarity_score = self.similar(clean_url, clean_site)

                if similarity_score == 100:
                    results = self.none;
                elif similarity_score > 0.8:
                    if similarity_score > 0.9:
                        results = self.severe 
                        check = True;
                    else:
                        results = self.suspicious
                    
                    similar_domains.append(site)

            # After checking against all sites, if any similar or matching sites were found, process them
            if len(similar_domains) > 0:
                answer = f"URL: {url}, Similar Legitimate Domain: {', '.join(similar_domains)}"
                points.append("The URL contains a domain that is similar to legitimate organisation(s).")
                    
            if results != self.none: 
                self.output(answer, points, results, rule)

            similar_domains.clear()  # Clear the list for the next URL in insecure_list
        
        if check: 
            self.final_score += self.severe
        else:
            self.final_score += results
    
    def urlrules(self, url_list):

        self.link_references_to_legitimate_organisations(url_list);

        
        return self.final_score, self.heuristics_detail
