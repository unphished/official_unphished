"""
+------------------------------------------------+
+           PDF REPORT GENERATION PAGE           +
+------------------------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Teo Eu Jin (Lead Developer)
"""

from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, Frame, PageTemplate, LongTable, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
import os
import re

def remove_html_tags(text):
    clean = re.compile('<.*?>')
    return re.sub(clean, '', text)


def create_automated_pdf(scan_type, output_filename, email_content, heuristics_results, heuristics_score, urlscanresult, attachment_scan_result, email_id):
    malicious_found = False
    result = None
    filename = None
    uploads_dir = './reports'
    os.makedirs(uploads_dir, exist_ok=True)
    total_points = 0
    max_points = 0
    doc = SimpleDocTemplate("./reports/" + output_filename, pagesize=A4, rightMargin=20, leftMargin=20, topMargin=20, bottomMargin=18)
    styles = getSampleStyleSheet()
    styles['BodyText'].fontName = 'Helvetica'
    styles.add(ParagraphStyle(name='Justify', alignment=1))
    # Define a new style called 'section_title'
    styles.add(ParagraphStyle(name='section_title',
                            fontSize=12,
                            leading=14,
                            spaceAfter=12,
                            alignment=1,
                            underline=True))
    Story = []
    logo = "./static/images/unphished_logo_slogan_light.png"
    im = Image(logo)
    Story.append(im)

    Story.append(Spacer(1, 3*cm))

    def add_dns_section(cuckoo_result):
        if cuckoo_result['DNS']:
            title = Paragraph("DNS", styles["section_title"])
            Story.append(title)
            table_data = [["Type", "Name", "Response", "Post-Analysis Lookup"]]
            for DNS in cuckoo_result['DNS']:
                table_data.append([Paragraph(DNS[0]), Paragraph(DNS[1]), Paragraph(DNS[2]), Paragraph(DNS[3])])

            table = LongTable(table_data, colWidths=[1*cm, 5*cm, 2*cm, 10*cm])
            table_style = TableStyle([
                ('BOX', (0,0), (-1,-1), 1, colors.black),
                ('GRID', (0,1), (-1,-1), 1, colors.black),
                ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                ('LEFTPADDING', (0,0), (-1,-1), 5),
                ('RIGHTPADDING', (0,0), (-1,-1), 5),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ])
            table.setStyle(table_style)
            Story.append(table)
            Story.append(Spacer(1, 0.5*cm))
        else:
            title = Paragraph("DNS not found", styles["section_title"])
            Story.append(title)

    def add_hosts_section(cuckoo_result):
        if cuckoo_result["Hosts"]:
            table_data = []
            row_data = []
            counter = 0

            title = Paragraph("Hosts", styles["section_title"])
            Story.append(title)

            for hosts in cuckoo_result['Hosts']:
                row_data.append(hosts)
                counter += 1

                if counter == 3:
                    table_data.append(row_data)
                    row_data = []
                    counter = 0

            if row_data:
                table_data.append(row_data)
            
            table = LongTable(table_data, colWidths=[6*cm, 6*cm, 6*cm])
            table_style = TableStyle([
                ('BOX', (0,0), (-1,-1), 1, colors.black),
                ('GRID', (0,0), (-1,-1), 1, colors.black),
                ('LEFTPADDING', (0,0), (-1,-1), 5),
                ('RIGHTPADDING', (0,0), (-1,-1), 5),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ])
            table.setStyle(table_style)
            Story.append(table)
            Story.append(Spacer(1, 0.5*cm))
        else:
            title = Paragraph("No Hosts Found", styles["section_title"])
            Story.append(title)


    def add_detected_signatures_section(cuckoo_result, result):
        title = Paragraph("Detected Signatures", styles["section_title"])
        Story.append(title)

        table_data = []
        header_rows = []

        def process_signatures(cuckoo_result, signature_type, table_data, header_rows, result):
            table_data.append([signature_type])
            header_rows.append(len(table_data) - 1)

            signatures = cuckoo_result.get(signature_type, [])
            if not signatures:
                table_data.append([f"No {signature_type.lower()} signatures found.", "N/A"])
            else:
                for signature in signatures:
                    result = "Malicious"
                    table_data.append([Paragraph(signature[0], styles['Normal']), Paragraph(signature[1], styles['Normal'])])
            return result

        signature_types = ["Suspicious", "Potential", "Critical"]
        for signature_type in signature_types:
            result = process_signatures(cuckoo_result, signature_type, table_data, header_rows, result)

        table = LongTable(table_data, colWidths=[16*cm, 2*cm])
        style = TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BOX', (0,0), (-1,-1), 1, colors.black),
            ('GRID', (0,0), (-1,-1), 1, colors.black),
        ])

        for row in header_rows:
            style.add('BACKGROUND', (0, row), (-1, row), colors.lightgrey)
            style.add('SPAN', (0, row), (-1, row))
            style.add('FONT', (0, row), (-1, row), 'Helvetica-Bold', 12)

        table.setStyle(style)
        Story.append(table)
        Story.append(Spacer(1, 0.5*cm))
        print("MALICIOUS FOUND: ", result)
        return result

    def add_attachment_table(attachment):
        table_data = []

        # Add attachment data to the table
        labels = ["Filename", "Type", "Size", "MD5", "SHA1", "SHA256", "Verdict"]
        table_data.append([labels[0], attachment.get('submit_name', 'N/A')])
        for label in labels[1:]:
            table_data.append([label, attachment.get(label.lower(), 'N/A')])

        # Create the table
        table = LongTable(table_data, colWidths=[3*cm, 15*cm])

        # Create a table style
        table_style = TableStyle([
            ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
            ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),  # Add a lightgrey background to the header row
        ])

        # Apply the table style to the table
        table.setStyle(table_style)

        # Add table to the story
        Story.append(table)

        # Add a spacer between tables
        Story.append(Spacer(1, 0.5*cm))

    def create_mitre_attack_tables(hybrid_analysis_result, total_points):
        styles = getSampleStyleSheet()
        mitre_attack_data = {}
        for result in hybrid_analysis_result:
            mitre_attcks = result.get('mitre_attcks', [])
            for attack in mitre_attcks:
                tactic = attack.get('tactic', 'N/A')
                technique = attack.get('technique', 'N/A')
                parent_technique = attack.get('parent_technique', 'N/A')
                attck_id = attack.get('attck_id', 'N/A')
                attck_id_wiki = attack.get('attck_id_wiki', 'N/A')
                attck = attck_id + " | " + attck_id_wiki
                if tactic not in mitre_attack_data:
                    mitre_attack_data[tactic] = []
                mitre_attack_data[tactic].append([technique, parent_technique, attck])

        if not mitre_attack_data:
            no_attacks = Paragraph("No MITRE ATT&CK data was found.", styles["BodyText"])
            Story.append(no_attacks)
        else:
            total_points += 10
            for tactic, data in mitre_attack_data.items():
                table_data = [["Tactic", Paragraph(tactic, styles['Normal'])]]
                for row in data:
                    technique, parent_technique, attck = row
                    table_data.extend([["Technique", Paragraph(technique, styles['Normal'])], ["ATT&CK ID", Paragraph(attck, styles['Normal']), "Parent Technique", Paragraph(parent_technique, styles['Normal'])]])
                table = LongTable(table_data, colWidths=[2.5*cm, 6*cm, 3.5*cm, 6*cm])
                table_style = TableStyle([
                    ('BOX', (0,0), (-1,-1), 1, colors.black),
                    ('GRID', (0,1), (-1,-1), 1, colors.black),
                    ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                    ('LEFTPADDING', (0,0), (-1,-1), 5),
                    ('RIGHTPADDING', (0,0), (-1,-1), 5),
                    ('TOPPADDING', (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                    ('SPAN', (1, 1), (3, 1)),
                ])
                table.setStyle(table_style)
                Story.append(table)
                Story.append(Spacer(1, 1*cm))
        return total_points

    Story.append(Spacer(1, 1*cm))
    # test data
    if email_content:
        total_points += heuristics_score
        max_points += 95
        # Extract email content
        sender, subject, to_recipients, cc_recipients, bcc_recipients, bodycontent = email_content

        # Create a Paragraph for the body content
        bodycontent = remove_html_tags(bodycontent)
        styles["BodyText"].fontName = 'Helvetica'
        bodycontent_paragraph = Paragraph(bodycontent, styles["BodyText"])
    

        # Modify the Title style to align text to the left
        styles["Title"].alignment = TA_CENTER
        styles["Title"].fontSize = 13
        styles["Title"].spaceAfter = 0

        # Create a Paragraph for the title
        title = Paragraph("Email Content", styles["Title"])

        # Add title to the story
        Story.append(title)

        if isinstance(to_recipients, list):
            to_recipients = ", ".join([recipient["emailAddress"]["name"] for recipient in to_recipients])

        if isinstance(sender, dict):
            sender = sender["emailAddress"]["address"]

        # Create table data
        data = [
            [Paragraph("<b>To: " + to_recipients + "</b>", styles["BodyText"])],
            [Paragraph("<b>From: " + sender + "</b>", styles["BodyText"])],
            [Paragraph("<b>Subject: " + subject + "</b>", styles["BodyText"])],
            [""],
            [bodycontent_paragraph]
        ]

        # Create table
        table = Table(data, colWidths=[18*cm])

        # Create a table style
        table_style = TableStyle([
            ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
        ])

        # Apply the table style to the table
        table.setStyle(table_style)

        # Add table to story
        Story.append(table)

        Story.append(Spacer(1, 0.5*cm))

    if heuristics_results:
        title = Paragraph("Phishing heuristics rules matched", styles["Title"])
        Story.append(title)

        # Initialize table data with headers, if needed
        table_data = []

        for result in heuristics_results:
            (rule, data), = result.items()
            if not data["points"]:  # This checks if the list is empty
                data["points"] = ["N/A"]
            # Format the rule name and data for the table row
            combined_info = "<b>Rule #{}:</b> {} ({})".format(rule, data["points"][0], data["answer"])
            combined_paragraph = Paragraph(combined_info, styles["BodyText"])
            # Append the combined string as a single item in a row
            table_data.append([combined_paragraph])

        # Create the table
        if table_data:  # Check if there's any data to display
            table = LongTable(table_data, colWidths=[18*cm])
            table_style = TableStyle([
                ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
                ('GRID', (0,0), (-1,-1), 1, colors.black),  # Add cell dividers
                ('LEFTPADDING', (0,0), (-1,-1), 5),  # Add left padding
                ('RIGHTPADDING', (0,0), (-1,-1), 5),  # Add right padding
                ('TOPPADDING', (0,0), (-1,-1), 5),  # Add top padding
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),  # Add bottom padding
            ])
            table.setStyle(table_style)
            Story.append(table)

        Story.append(Spacer(1, 0.5*cm))

        Story.append(PageBreak())

    # Check if urlscanresult is empty
    if not urlscanresult:
        # If it's empty, add a paragraph stating that no URLs were found
        no_urls = Paragraph("No URLs were found or URL not recognised", styles["Title"])
        Story.append(no_urls)
    else:
        # Add each URL and its scan result as a row in the table data
        max_points += 40
        for url, result, url_cuckoo_result in urlscanresult:
            # Create table data with a header row

            title = Paragraph("<b>URL: " + url + "</b>", styles["section_title"])
            Story.append(title)

            table_data = []
            if not result:
                result = "No result found"
                table_data.append(["Threat Type: " + result])
            else:
                print(result)
                table_data.append(["Threat Type: " + result["matches"][0]["threatType"]])
                if result["matches"][0]["threatType"] == "malicious" and not malicious_found:
                    total_points += 40
                    malicious_found = True

            # Create the table
            table = LongTable(table_data, colWidths=[18*cm])

            # Create a table style
            table_style = TableStyle([
                ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
            ])

            # Apply the table style to the table
            table.setStyle(table_style)

            # Add table to the story
            Story.append(table)

            Story.append(Spacer(1, 0.5*cm))
            
            if url_cuckoo_result:

                if url_cuckoo_result['DNS']:
                    title = Paragraph("DNS", styles["section_title"])

                    # Add title to the story
                    Story.append(title)

                    table_data = []
                    table_data.append(["Type", "Name", "Response", "Post-Analysis Lookup"])
                    
                    for DNS in url_cuckoo_result['DNS']:
                        table_data.append([DNS[0], DNS[1], DNS[2], DNS[3]])
                    

                    # Create the table
                    table = LongTable(table_data, colWidths=[1*cm, 5*cm, 2*cm, 10*cm])

                    # Create a table style
                    table_style = TableStyle([
                        ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
                        ('GRID', (0,1), (-1,-1), 1, colors.black),  # Add cell dividers
                        ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),  # Add a lightgrey background to the header row
                        ('LEFTPADDING', (0,0), (-1,-1), 5),  # Add left padding
                        ('RIGHTPADDING', (0,0), (-1,-1), 5),  # Add right padding
                        ('TOPPADDING', (0,0), (-1,-1), 5),  # Add top padding
                        ('BOTTOMPADDING', (0,0), (-1,-1), 5),  # Add bottom padding
                    ])

                    # Apply the table style to the table
                    table.setStyle(table_style)

                    # Add table to the story
                    Story.append(table)

                    Story.append(Spacer(1, 0.5*cm))

                table_data = []
                row_data = []
                counter = 0

                title = Paragraph("Hosts", styles["section_title"])

                # Add title to the story
                Story.append(title)

                for hosts in url_cuckoo_result['Hosts']:
                    row_data.append(hosts)
                    counter += 1

                    if counter == 4:
                        table_data.append(row_data)
                        row_data = []
                        counter = 0

                # Append any remaining hosts that didn't make a complete row
                if row_data:
                    table_data.append(row_data)
                
                if table_data:
                    # Create the table
                    table = LongTable(table_data, colWidths=[4.5*cm, 4.5*cm, 4.5*cm, 4.5*cm])

                    # Create a table style
                    table_style = TableStyle([
                        ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
                        ('GRID', (0,0), (-1,-1), 1, colors.black),  # Add cell dividers
                        ('LEFTPADDING', (0,0), (-1,-1), 5),  # Add left padding
                        ('RIGHTPADDING', (0,0), (-1,-1), 5),  # Add right padding
                        ('TOPPADDING', (0,0), (-1,-1), 5),  # Add top padding
                        ('BOTTOMPADDING', (0,0), (-1,-1), 5),  # Add bottom padding
                    ])

                    # Apply the table style to the table
                    table.setStyle(table_style)

                    # Add table to the story
                    Story.append(table)

                Story.append(Spacer(1, 0.5*cm))

                title = Paragraph("Detected Signatures", styles["section_title"])

                # Add title to the story
                Story.append(title)

                table_data = []
                header_rows = []

                table_data.append(["Suspicious"])
                header_rows.append(len(table_data) - 1)

                if not url_cuckoo_result['Suspicious']:
                    table_data.append(["No suspicious signatures found.", "N/A"])
                else:
                    for signature in url_cuckoo_result['Suspicious']:
                        table_data.append([Paragraph(signature[0], styles['Normal']), Paragraph(signature[1], styles['Normal'])])

                table_data.append(["Potential"])
                header_rows.append(len(table_data) - 1)

                if not url_cuckoo_result['Potential']:
                    table_data.append(["No potential signatures found.", "N/A"])
                else:
                    for signature in url_cuckoo_result['Potential']:
                        table_data.append([Paragraph(signature[0], styles['Normal']), Paragraph(signature[1], styles['Normal'])])
                table_data.append(["Critical"])
                header_rows.append(len(table_data) - 1)

                if not url_cuckoo_result['Critical']:
                    table_data.append(["No critical signatures found." , "N/A"])
                else:
                    for signature in url_cuckoo_result['Critical']:
                        result = "Malicious"
                        table_data.append([Paragraph(signature[0], styles['Normal']), Paragraph(signature[1], styles['Normal'])])

                # Create the table
                table = LongTable(table_data, colWidths=[16*cm, 2*cm])

                # Define the table style
                style = TableStyle([
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
                    ('GRID', (0,0), (-1,-1), 1, colors.black),  # Add cell dividers
                ])

                # Apply the style to the headers
                for row in header_rows:
                    style.add('BACKGROUND', (0, row), (-1, row), colors.lightgrey)
                    style.add('SPAN', (0, row), (-1, row)),  # Merge the cells in the header row
                    style.add('FONT', (0, row), (-1, row), 'Helvetica-Bold', 12)  # Make the header row bold


                # Apply the style to the table
                table.setStyle(style)

                # Add the table to the story
                Story.append(table)

                Story.append(Spacer(1, 0.3*cm))

    # If it's not empty, proceed with creating the tables
    if attachment_scan_result:
        Story.append(PageBreak())

        title = Paragraph("Attachments", styles["Title"])

        # Add title to the story
        Story.append(title)

        for attachment in attachment_scan_result:
            filename = attachment.get('filename', {})
            malwarebaazar_result = attachment.get('malwarebaazar_result', {})
            cuckoo_result = attachment.get('cuckoo_result', {})
            hybridanalysis_result = attachment.get('hybrid_analysis_result', {})

            # Create a Paragraph for the filename
            filename_paragraph = Paragraph("<b>Filename: " + filename + "</b>", styles["section_title"])
            Story.append(filename_paragraph)

            if malwarebaazar_result:
                malwarebaazar_result = malwarebaazar_result['data'][0]
                table_data = []
                table_data.append(["MD5 Hash", malwarebaazar_result.get('md5_hash', 'N/A')])
                table_data.append(["SHA256 Hash", malwarebaazar_result.get('sha256_hash', 'N/A')])
                table_data.append(["File Size", malwarebaazar_result.get('file_size', 'N/A')])
                table_data.append(["First Seen", malwarebaazar_result.get('first_seen', 'N/A')])
                table_data.append(["Last Seen", malwarebaazar_result.get('last_seen', 'N/A')])
                
                # Create the table
                table = LongTable(table_data, colWidths=[3*cm, 15*cm])

                # Create a table style
                table_style = TableStyle([
                    ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
                    ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),  # Add a lightgrey background to the header row
                ])

                # Apply the table style to the table
                table.setStyle(table_style)

                # Add table to the story
                Story.append(table)

                # Add a spacer between tables
                Story.append(Spacer(1, 0.5*cm))

                title = Paragraph("Yara Rules", styles["section_title"])
                Story.append(title)
                

                for rule in malwarebaazar_result.get('yara_rules', []):
                    table_data = []
                    description = rule.get("description", "None")
                    reference = rule.get("reference", "None")
                    # Replace None with "None" for display purposes
                    description = "None" if description is None else description
                    reference = "None" if reference is None else reference
                    table_data.append([rule.get("rule_name", "None")])
                    table_data.append([Paragraph(description), Paragraph(reference)])

                    table = LongTable(table_data, colWidths=[12*cm, 6*cm])
                    table_style = TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),  # Add a lightgrey background to the header row
                        ('BOX', (0,0), (-1,-1), 1, colors.black),
                        ('GRID', (0,0), (-1,-1), 1, colors.black),
                        ('LEFTPADDING', (0,0), (-1,-1), 5),
                        ('RIGHTPADDING', (0,0), (-1,-1), 5),
                        ('TOPPADDING', (0,0), (-1,-1), 5),
                        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                        ('SPAN', (0,0), (1,0)),
                    ])
                    table.setStyle(table_style)
                    Story.append(table)

                    Story.append(Spacer(1, 0.5*cm))
                
                title = Paragraph("Vendor Intel", styles["section_title"])
                Story.append(title)

                table_data = []
                vendorintel = malwarebaazar_result.get('vendor_intel', {})
                vxcube = vendorintel.get('vxCube', 'N/A')
                title = Paragraph("vxCube", styles["section_title"])
                Story.append(title)
                for behaviour in vxcube["behaviour"]:
                    content = "{} ({})".format(behaviour["rule"], behaviour["threat_level"])
                    table_data.append([Paragraph(content, styles['Normal'])])
                table = LongTable(table_data, colWidths=[18*cm])
                table_style = TableStyle([
                    ('BOX', (0,0), (-1,-1), 1, colors.black),
                    ('GRID', (0,0), (-1,-1), 1, colors.black),
                    ('LEFTPADDING', (0,0), (-1,-1), 5),
                    ('RIGHTPADDING', (0,0), (-1,-1), 5),
                    ('TOPPADDING', (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ])
                table.setStyle(table_style)
                Story.append(table)

                Story.append(Spacer(1, 0.5*cm))
                
                table_data = []

                title = Paragraph("Triage", styles["section_title"])
                Story.append(title)

                Triage = vendorintel.get('Triage', 'N/A')

                for signatures in Triage["signatures"]:
                    table_data.append([signatures["signature"]])
                
                table = LongTable(table_data, colWidths=[18*cm])
                table_style = TableStyle([
                    ('BOX', (0,0), (-1,-1), 1, colors.black),
                    ('GRID', (0,0), (-1,-1), 1, colors.black),
                    ('LEFTPADDING', (0,0), (-1,-1), 5),
                    ('RIGHTPADDING', (0,0), (-1,-1), 5),
                    ('TOPPADDING', (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ])
                table.setStyle(table_style)
                Story.append(table)

                Story.append(Spacer(1, 0.5*cm))

            else:
                if cuckoo_result and hybridanalysis_result:
                    max_points += 40
                    print("cuckoo and hybrid")
                    if not isinstance(hybridanalysis_result, list):
                        hybridanalysis_result = [hybridanalysis_result]
                    for attachment in hybridanalysis_result:
                        add_attachment_table(attachment)

                    result = add_detected_signatures_section(cuckoo_result, result)

                    for attachment in hybridanalysis_result:
                        create_mitre_attack_tables(hybridanalysis_result, total_points)

                    add_dns_section(cuckoo_result)

                    add_hosts_section(cuckoo_result)                    
                elif cuckoo_result:
                    max_points += 40
                    print("cuckoo_result")
                    result = add_detected_signatures_section(cuckoo_result, result)
                    print("Result: ", result)

                    add_dns_section(cuckoo_result)

                    add_hosts_section(cuckoo_result)

                    
                elif hybridanalysis_result:
                    print("hybrid")
                    # If hybrid_analysis_result is not a list, make it a list
                    if not isinstance(hybridanalysis_result, list):
                        hybridanalysis_result = [hybridanalysis_result]
                    # If it's not empty, proceed with creating the tables
                    for attachment in hybridanalysis_result:
                        # Create a table data with a header row
                        add_attachment_table(attachment)

                        create_mitre_attack_tables(hybridanalysis_result, total_points)
                else:
                    # If it's empty, add a paragraph stating that no attachments were found
                    no_attachments = Paragraph("No results were found.", styles["Title"])
                    Story.append(no_attachments)
                
                Story.append(PageBreak())
    if malicious_found == True:
        result = "Malicious"

    elif result not in ["Suspicious", "Malicious", "Clean"]:
        if total_points >= 35:
            result = "Suspicious"
        if total_points >= 50:
            result = "Malicious"
        if total_points < 35:
            result = "Clean"


    
    # print("Total Points: ", total_points)

    if email_content:
        subject = email_content[1]
    else:
        subject = "No Subject"

    if email_id:
        email_id = email_id
    else:
        email_id = "No Email ID"

    def add_metadata(canvas, doc):
        canvas.setFont("Helvetica", 12)  # Using a standard font
        canvas.setAuthor('Unphished')
        canvas.setTitle(output_filename)
        canvas.setKeywords([scan_type, result])
        canvas.setSubject(subject)
        canvas.setProducer(email_id)
        canvas.setCreator(None)

        if doc.page == 1:
            canvas.setFont("Helvetica", 24)  # Change font and size for drawString

            if result == "Suspicious":
                canvas.drawString(200, 600, f"Result: {result}")
            elif result == "Malicious":
                canvas.drawString(210, 600, f"Result: {result}")
            else:
                canvas.drawString(230, 600, f"Result: {result}")  # Adjust x, y coordinates as needed

            canvas.setFont("Helvetica", 12)  # Reset font and size
            canvas.drawString(260, 575, f"Total Points: {total_points}")

    # Build the PDF
    doc.build(Story, onFirstPage=add_metadata, onLaterPages=add_metadata)

    return result, filename

def return_email_pdf(emailid ,email_content, filename):
    uploads_dir = './send_mail'
    os.makedirs(uploads_dir, exist_ok=True)
    doc = SimpleDocTemplate("./send_mail/" + emailid + ".pdf", pagesize=A4, rightMargin=20, leftMargin=20, topMargin=20, bottomMargin=18)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Justify', alignment=1))
    Story = []
    logo = "./static/images/unphished_logo_slogan_light.png"
    im = Image(logo)
    Story.append(im)

    Story.append(Spacer(1, 1*cm))

    if email_content:
        # Extract email content
        sender, subject, to_recipients, cc_recipients, bcc_recipients, bodycontent = email_content

        # Create a Paragraph for the body content
        bodycontent = remove_html_tags(bodycontent)
        styles["BodyText"].fontName = 'Helvetica'
        bodycontent_paragraph = Paragraph(bodycontent, styles["BodyText"])
    

        # Modify the Title style to align text to the left
        styles["Title"].alignment = TA_CENTER
        styles["Title"].leftIndent = 15 # Adjust this value to your preference
        styles["Title"].fontSize = 13
        styles["Title"].spaceAfter = 0

        # Create a Paragraph for the title
        title = Paragraph("Email Content", styles["Title"])

        # Add title to the story
        Story.append(title)

        if isinstance(to_recipients, list):
            to_recipients = ", ".join([recipient["emailAddress"]["name"] for recipient in to_recipients])

        if isinstance(sender, dict):
            sender = sender["emailAddress"]["address"]

        # Create table data
        data = [
            ["To: " + to_recipients],
            ["From: " + sender],
            ["Subject: " + subject],
            [""],
            [bodycontent_paragraph]
        ]

        # Create table
        table = Table(data, colWidths=[18*cm])

        # Create a table style
        table_style = TableStyle([
            ('BOX', (0,0), (-1,-1), 1, colors.black),  # Add a black border to the table
        ])

        # Apply the table style to the table
        table.setStyle(table_style)

        # Add table to story
        Story.append(table)

        Story.append(Spacer(1, 0.5*cm))
    
    if filename:
        Story.append(Spacer(1, 1*cm))
        title = Paragraph("Attachment", styles["Title"])
        Story.append(title)
        Story.append(Spacer(1, 0.5*cm))
         
        title = Paragraph("Filename: " + filename, styles["Title"])
        Story.append(title)

    
    # Modify the Title style to align text to the left
    styles["Title"].alignment = TA_LEFT
    styles["Title"].fontSize = 13
    styles["Title"].spaceAfter = 0    

    doc.build(Story)