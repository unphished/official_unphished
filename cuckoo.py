"""
+---------------------------------+
+           CUCKOO PAGE           +
+---------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Bryan Ng Kiat Ray (Lead Developer)
"""

import paramiko, time
from bs4 import BeautifulSoup 
import re
import os


def upload_file_to_cuckoo_automation(filepath,filename):
    try:
        # cuckoo vm settings 

        HOST = os.environ["CUCKOO_HOST"]
        USERNAME = os.environ["CUCKOO_USERNAME"]
        PASSWORD = os.environ["CUCKOO_PASSWORD"]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(HOST, username=USERNAME, password=PASSWORD)
        sftp = client.open_sftp()
        sftp.put(filepath, "/home/unphished/{}".format(str(filename)))



        stdin, stdout, stderr = client.exec_command('/home/unphished/.virtualenvs/sandbox/bin/cuckoo submit {}'.format(filename))
        output = str(stdout.read().decode())
        print(output)
        if output == None or output=="": 
            print("Cuckoo error")
        else:
            print(output)
            report_id = output.split("#",1)[1].strip()
            print('File uploaded successfully.')

            file_name = f".cuckoo/storage/analyses/{report_id}/reports/report.html"

            # Flag to indicate whether the folder is found
            file_found = False

            # Loop until the folder is found
            while not file_found:
                try:
                    sftp.stat(file_name)
                    print(f"The folder '{file_name}' exists.")
                    file_found = True
                except FileNotFoundError:
                    time.sleep(10)
                except IOError as e:
                    print(f"An IOError occurred: {e}")
                    break
            # print(stderr.read().decode())
            reporthtml_file = ".cuckoo/storage/analyses/{}/reports/report.html".format(report_id)
            # Download the report file from the remote server
            report_html = "cuckoo/report_{}.html".format(report_id)
            sftp.get(reporthtml_file, report_html)
            print(f"Report{report_id}.html file downloaded successfully.")

            reportjson_file = ".cuckoo/storage/analyses/{}/reports/report.json".format(report_id)
            # Download the report file from the remote server
            report_json = "cuckoo/report_{}.json".format(report_id)
            sftp.get(reportjson_file, report_json)
            print(f"Report{report_id}.json file downloaded successfully.")
            sftp.close()
            client.close()

            # Load the HTML content from a file
            with open(report_html, 'r', encoding='utf-8') as file:
                html_content = file.read()

            # Parse the HTML content with BeautifulSoup
            soup = BeautifulSoup(html_content, 'html.parser')

            # Extract the 'type' information
            file_info = soup.find('div', class_='block-section-col')
            type_li = file_info.find_all('li')
            for li in type_li:
                if 'type:' in li.get_text():
                    type_value = li.get_text().split('type:  ')[1]
                    break

            # Extract detected signatures
            suspicious_signatures = soup.find_all('li', class_="info")
            suspicious = []
            if suspicious_signatures and str(suspicious_signatures[0].get_text(strip=True))!='No signatures':

                for li in suspicious_signatures:
                    p = li.find('p')
                    events = p.find('small').get_text(strip=True)
                    p=p.get_text(strip=True)
                    p = str(p).replace(str(events), '').strip()
                    suspicious.append([p, events])

            potential_signatures = soup.find_all('li', class_="warning")
            potential = []
            if potential_signatures:
                
                for li in potential_signatures:
                    p = li.find('p')
                    events = p.find('small').get_text(strip=True)
                    p=p.get_text(strip=True)
                    p = str(p).replace(str(events), '').strip()
                    potential.append([p, events])

            critical_signatures = soup.find_all('li', class_="danger")
            critical = []
            if critical_signatures:
                
                for li in critical_signatures:
                    p = li.find('p')
                    events = p.find('small').get_text(strip=True)
                    p=p.get_text(strip=True)
                    p = str(p).replace(str(events), '').strip()
                    critical.append([p, events])



            # Extract network information
            network_block = soup.find('div', class_='block-network')
            if network_block == None:
                dns_output = []
            # DNS table
            else:
                dns_table = network_block.find('table')
                dns_rows = dns_table.find_all('tr')[1:]  # Skip header row
                dns_output = []
                for row in dns_rows:
                    cols = row.find_all('td')
                    dns_output.append([cols[0].get_text(strip=True),cols[1].get_text(strip=True),cols[2].get_text(strip=True),cols[3].get_text(strip=True)]) 



            # Hosts table
            hosts_header = soup.find('h5', text= re.compile('Host'))
            if hosts_header == None:
                ip_addresses = []
            else:
                # Find the <table> element after the hosts_header
                hosts_table = hosts_header.find_next()

                # Extract IP addresses from the <table>
                ip_addresses = [td.get_text(strip=True) for td in hosts_table.select('tbody td')]


            data = {
            "Type": type_value,
            "Suspicious" : suspicious,
            "Potential": potential,
            "Critical": critical,
            "DNS": dns_output,
            "Hosts": ip_addresses
            }
            return(data)
    except:
        print("Cannot reach cuckoo")
        data = {
            "Type": "",
            "Suspicious" : "",
            "Potential": "",
            "Critical": "",
            "DNS": "",
            "Hosts": ""
            }
        return(data)


def upload_url_to_cuckoo_automation(url):
    # cuckoo vm settings 
    try: 
        HOST = os.environ["CUCKOO_HOST"]
        USERNAME = os.environ["CUCKOO_USERNAME"]
        PASSWORD = os.environ["CUCKOO_PASSWORD"]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(HOST, username=USERNAME, password=PASSWORD)

        stdin, stdout, stderr = client.exec_command('/home/unphished/.virtualenvs/sandbox/bin/cuckoo submit -u {}'.format(url))
        output = str(stdout.read().decode())
        print(output)
        report_id = output.split("#",1)[1].strip()
        print('URL being scanned successfully.')
        sftp = client.open_sftp()
        file_name = f".cuckoo/storage/analyses/{report_id}/reports/report.html"

        # Flag to indicate whether the folder is found
        file_found = False

        # Loop until the folder is found
        while not file_found:
            try:
                sftp.stat(file_name)
                print(f"The folder '{file_name}' exists.")
                file_found = True
            except FileNotFoundError:
                time.sleep(10)
            except IOError as e:
                print(f"An IOError occurred: {e}")
                break

        
        reporthtml_file = ".cuckoo/storage/analyses/{}/reports/report.html".format(report_id)
        # Download the report file from the remote server
        report_html = "cuckoo/report_{}.html".format(report_id)
        sftp.get(reporthtml_file, report_html)
        print(f"Report{report_id}.html file downloaded successfully.")

        reportjson_file = ".cuckoo/storage/analyses/{}/reports/report.json".format(report_id)
        # Download the report file from the remote server
        report_json = "cuckoo/report_{}.json".format(report_id)
        sftp.get(reportjson_file, report_json)
        print(f"Report{report_id}.json file downloaded successfully.")
        sftp.close()
        client.close()

        # Load the HTML content from a file
        with open(report_html, 'r', encoding='utf-8') as file:
            html_content = file.read()

        # Parse the HTML content with BeautifulSoup
        soup = BeautifulSoup(html_content, 'html.parser')

        # Extract detected signatures
        suspicious_signatures = soup.find_all('li', class_="info")
        suspicious = []
        if suspicious_signatures and str(suspicious_signatures[0].get_text(strip=True))!='No signatures':

            for li in suspicious_signatures:
                p = li.find('p')
                events = p.find('small').get_text(strip=True)
                p=p.get_text(strip=True)
                p = str(p).replace(str(events), '').strip()
                suspicious.append([p, events])

        potential_signatures = soup.find_all('li', class_="warning")
        potential = []
        if potential_signatures:
            
            for li in potential_signatures:
                p = li.find('p')
                events = p.find('small').get_text(strip=True)
                p=p.get_text(strip=True)
                p = str(p).replace(str(events), '').strip()
                potential.append([p, events])

        critical_signatures = soup.find_all('li', class_="danger")
        critical = []
        if critical_signatures:
            
            for li in critical_signatures:
                p = li.find('p')
                events = p.find('small').get_text(strip=True)
                p=p.get_text(strip=True)
                p = str(p).replace(str(events), '').strip()
                critical.append([p, events])


        # Extract network information
        network_block = soup.find('div', class_='block-network')
        if network_block == None:
            dns_output = []
        # DNS table
        else:
            dns_table = network_block.find('table')
            dns_rows = dns_table.find_all('tr')[1:]  # Skip header row
            dns_output = []
            for row in dns_rows:
                cols = row.find_all('td')
                dns_output.append([cols[0].get_text(strip=True),cols[1].get_text(strip=True),cols[2].get_text(strip=True),cols[3].get_text(strip=True)]) 



        # Hosts table
        hosts_header = soup.find('h5', text= re.compile('Host'))
        if hosts_header == None:
            ip_addresses = []
        else:
            # Find the <table> element after the hosts_header
            hosts_table = hosts_header.find_next()

            # Extract IP addresses from the <table>
            ip_addresses = [td.get_text(strip=True) for td in hosts_table.select('tbody td')]


        data = {
        "Suspicious" : suspicious,
        "Potential": potential,
        "Critical": critical,
        "DNS": dns_output,
        "Hosts": ip_addresses
        }
        return(data)
    except:
        print("Cannot reach cuckoo")
        data = {
            "Suspicious" : "",
            "Potential": "",
            "Critical": "",
            "DNS": "",
            "Hosts": ""
            }
        return(data)