"""
+-----------------------------------+
+           START UP PAGE           +
+-----------------------------------+
The following members of DISM/FT/3A/61 are worked on this page:
1. Bryan Ng Kiat Ray (Lead Developer)
2. Teo Eu Jin (Lead Developer)
"""

from flask import Flask, render_template, url_for, jsonify, request, flash, redirect, Response, send_file, send_from_directory, session, abort
from werkzeug.security import check_password_hash, generate_password_hash
from flask_migrate import Migrate
import os
from dotenv import load_dotenv
import time
from database import db
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from cuckoo import upload_file_to_cuckoo_automation, upload_url_to_cuckoo_automation
from scan import upload_file_to_hybrid_analysis, upload_url_to_google_safebrowsing
from malwarehashscan import query_malwarebazaar
from mail import download_all_emails, increment_or_create_counter, send_email
import threading
from flask_caching import Cache
from werkzeug.utils import secure_filename
import datetime
from flask_session import Session
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SelectField, HiddenField, SubmitField
from wtforms.validators import DataRequired, EqualTo
from PyPDF2 import PdfReader, PdfWriter
from pdf import create_automated_pdf
from automaticscan import start_scanning
from models import Email, User, Blacklist, Email_counter, tips
from flask_wtf.csrf import CSRFProtect, generate_csrf
from datetime import timedelta
from functools import wraps
import random


load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["SQLALCHEMY_DATABASE_URI"]
app.config["WTF_CSRF_TIME_LIMIT"] = 86400
app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_PERMANENT"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=1)

Session(app)

# Initialize the session
Session(app)

@app.before_request
def make_session_permanent():
    session.permanent = True

db.init_app(app)
migrate = Migrate(app, db)
cache = Cache(app, config={'CACHE_TYPE': 'simple'})
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'info'
csrf = CSRFProtect(app)


def is_list(value):
    return isinstance(value, list)

app.jinja_env.tests['list'] = is_list

class UserSession(UserMixin, User):
    pass

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(UserSession, int(user_id))

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])

class SignupForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(),
        EqualTo('password', message='Passwords must match.')  # Ensure the confirm password matches the password
    ])
    submit = SubmitField('Sign Up')

class UpdateProfileForm(FlaskForm):
    id = HiddenField('ID')
    username = StringField('Username', validators=[DataRequired()])
    email = StringField('Email', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Save')

class UpdateUserForm(FlaskForm):
    id = HiddenField('ID')
    username = StringField('Username', validators=[DataRequired()])
    email = StringField('Email', validators=[DataRequired()])
    role = StringField('Role', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Save')

class AddUserForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    email = StringField('Email', validators=[DataRequired()])
    role = StringField('Role', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Add User')

class AddTipForm(FlaskForm):
    content = StringField('Content', validators=[DataRequired()])
    submit = SubmitField('Add Tip')

class UpdateTipForm(FlaskForm):
    id = HiddenField('ID')
    content = StringField('Content', validators=[DataRequired()])
    submit = SubmitField('Save')

@app.context_processor
def inject_form():
    return dict(Profile_form=UpdateProfileForm())

# Define a route for the root URL '/'
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['GET','POST'])
@login_required
def scan():
    if request.method == 'POST':
        sessionlist = ["hybrid_result", "cuckoo_result", "malwarebazaar_result", "result", "filename", "google_result", "url_cuckoo_result", "url"]
        for key in sessionlist:
            if key in session:
                session.pop(key)
        if 'file_button' in request.form:
            file = request.files.get('fileUpload')
            if file is not None:
                uploads_dir = 'uploads'
                os.makedirs(uploads_dir, exist_ok=True)
                file_path = os.path.join('uploads', secure_filename(file.filename))
                file.save(file_path)
                print(file_path, file.filename)
                malwarebazaar_result = query_malwarebazaar(file_path)
                session['malwarebazaar_result'] = malwarebazaar_result
                if malwarebazaar_result is None:
                    cuckoo_result = upload_file_to_cuckoo_automation(file_path,file.filename)
                    session['cuckoo_result'] = cuckoo_result
                session['filename'] = file.filename
                if os.path.exists(file_path):
                    os.remove(file_path)
                return redirect(url_for('result'))
            else:
                print("No file uploaded.")

        elif 'url_button' in request.form:
            url = request.form.get('url')
            google_result = upload_url_to_google_safebrowsing(url)
            print(google_result)
            cuckoo_result = upload_url_to_cuckoo_automation(url)

            session["url"] = url
            session["google_result"] = google_result
            session["url_cuckoo_result"] = cuckoo_result
            url = url_for('result')
            return redirect(url)
        
    reports_dir = ['reports']
    reports = []

    for dir in reports_dir:
        report_files = os.listdir(dir)
        for report_file in report_files:
            if os.path.isfile(os.path.join(dir, report_file)):
                with open(os.path.join(dir, report_file), 'rb') as file:
                    reader = PdfReader(file)
                    metadata = reader.metadata
                keywords = metadata.get('/Keywords', [])
                if isinstance(keywords, str):
                    keywordlist = keywords.split(', ')
                else:
                    keywordlist = keywords
                scantype = keywordlist[0]
                result = keywordlist[1]
                if report_file.split('_')[2].split('.pdf')[0] == current_user.username:
                    reports.append({
                        'filename': report_file,
                        'generatedby': scantype,
                        'result': result,
                        'subject': metadata.get('/Subject', ''),
                    })

    tip_list = tips.query.all()

    random.shuffle(tip_list)

    if len(tip_list) > 0:

        first_tip = tip_list[0].content
    
    else:  
        first_tip = "No tips available"
        
    csrf_token = generate_csrf()

    return render_template('scan.html', reports=reports, csrf_token=csrf_token, tip=first_tip)  # render the scan page

@app.route('/result')
@login_required
def result():
    username = current_user.username
    attachmentresult = []
    url_result = []
    malwarebazaar_result = None
    hybrid_analysis_result = None
    cuckoo_result = None
    if session.get('filename') is not None:
        filename = session.get('filename')
    else:
        filename = None
    if session.get('malwarebazaar_result') is not None:
        malwarebazaar_result = session.get('malwarebazaar_result')
    elif session.get('cuckoo_result') is not None:
        hybrid_analysis_result = session.get('hybrid_result')
        cuckoo_result = session.get('cuckoo_result')
        now = datetime.datetime.now()
        date_time_string = now.strftime("%Y-%m-%d_%H-%M-%S")
        output_path =  date_time_string + "_" + username + '.pdf'
        scan_type = "File"
        attachmentresult.append({
            "filename": filename,
            "malwarebaazar_result": malwarebazaar_result,
            "hybrid_analysis_result": hybrid_analysis_result,
            "cuckoo_result": cuckoo_result
        })
        
        if all(value is None for value in attachmentresult[0].values()):
            attachmentresult = None

        create_automated_pdf(scan_type, output_path, None, None, None, None, attachmentresult, None)

    elif session.get('google_result') is not None or session.get('url_cuckoo_result') is not None:
        google_result = session.get('google_result')
        url_cuckoo_result = session.get('url_cuckoo_result')
        now = datetime.datetime.now()
        date_time_string = now.strftime("%Y-%m-%d_%H-%M-%S")
        output_path =  date_time_string + "_" + username + '.pdf'
        scan_type = "URL"
        url = session.get('url')
        url_result.append((url, google_result, url_cuckoo_result))

        create_automated_pdf(scan_type, output_path, None, None, None, url_result, None, None)
    sessionlist = ["hybrid_result", "cuckoo_result", "malwarebazaar_result", "result", "filename", "google_result", "url_cuckoo_result", "url"]
    for key in sessionlist:
        if key in session:
            session.pop(key)
    

    with open(os.path.join('reports', output_path), 'rb') as file:
        reader = PdfReader(file)
        metadata = reader.metadata
        keywords = metadata.get('/Keywords', [])
        if isinstance(keywords, str):
            keywordlist = keywords.split(', ')
        else:
            keywordlist = keywords
        scantype = keywordlist[0]
        result = keywordlist[1]
        reports = {
            'filename': output_path,
            'generatedby': scantype,
            'result': result,
            'subject': metadata.get('/Subject', ''),
        }

    return render_template('result.html', result=attachmentresult, pdf_path=output_path, report=reports)

@app.route('/admin_reports')
@admin_required
def admin_reports():
    # if current_user.role == 'admin':
    reports_dir = ['reports']
    reports = []
    now = time.time()
    thirty_days_ago = now - (30 * 86400) 

    for dir in reports_dir:
        report_files = os.listdir(dir)
        for report_file in report_files:
            file_path = os.path.join(dir, report_file)
            file_creation_time = os.path.getctime(os.path.join(dir, report_file))
            if file_creation_time < thirty_days_ago:
                if os.path.isfile(file_path):
                    os.remove(file_path)
            else:
                if os.path.isfile(file_path):
                    with open(file_path, 'rb') as file:
                        reader = PdfReader(file)
                        metadata = reader.metadata
                    keywords = metadata.get('/Keywords', [])
                    if isinstance(keywords, str):
                        keywordlist = keywords.split(', ')
                    else:
                        keywordlist = keywords
                    scantype = keywordlist[0]
                    result = keywordlist[1]
                    print(result)
                    reports.append({
                        'filename': report_file,
                        'generatedby': scantype,
                        'result': result,
                        'subject': metadata.get('/Subject', ''),
                    })
                
    return render_template('reports.html', reports=reports)
    # else:
    #     return redirect(url_for('index'))

@app.route('/admin_dashboard')
@admin_required
def admin_dashboard():
    csrf_token = generate_csrf()
    return render_template('dashboard.html', csrf_token=csrf_token)

@app.route('/user_management', methods=['GET', 'POST'])
@admin_required
def user_management():
    User_form = UpdateUserForm()
    Add_form = AddUserForm()
    
    if request.method == 'POST':
        form_type = request.form.get('form_type')
        
        if form_type == 'update_user' and User_form.validate_on_submit():
            user_id = request.form.get('id')
            username = request.form.get('username')
            email = request.form.get('email')
            role = request.form.get('role')
            password = request.form.get('password')

            user = User.query.filter_by(id=user_id).first()
            if user:
                user.username = username
                user.email = email
                user.role = role
                if password:
                    user.password = generate_password_hash(password)
                db.session.commit()
                flash('User updated successfully.', 'success')
            else:
                flash('User not found.', 'danger')
        
        elif form_type == 'add_user' and Add_form.validate_on_submit():
            username = request.form.get('username')
            email = request.form.get('email')
            role = request.form.get('role')
            password = request.form.get('password')
            if User.query.filter_by(email=email).first():
                flash('Email already exists.', 'danger')
                return redirect(url_for('user_management'))
            # Add user logic here
            new_user = User(username=username, email=email, role=role, password=generate_password_hash(password))
            db.session.add(new_user)
            db.session.commit()
            flash('User added successfully.', 'success')

    users = User.query.all()
    return render_template('user_management.html', users=users, User_form=User_form, Add_form=Add_form)

@app.route('/email_counts')
@admin_required
def email_counts():
    # Fetch all records from the database, ordered by date
    data = Email_counter.query.order_by(Email_counter.date).all()
    data_1day = Email_counter.query.order_by(Email_counter.date.desc()).limit(1).all()
    
    # Extract dates and counts for each category
    dates = [record.date.strftime('%Y-%m-%d') for record in data]
    malicious_counts = [record.malicious for record in data]
    suspicious_counts = [record.suspicious for record in data]
    clean_counts = [record.clean for record in data]    

    body_duration = [record.body_duration for record in data_1day]
    url_duration = [record.url_duration for record in data_1day]
    attachment_duration = [record.attachment_duration for record in data_1day]
    pdf_duration = [record.pdf_duration for record in data_1day]

    url_count = [record.url_count for record in data]
    body_count = [record.body_count for record in data]
    attachment_count = [record.attachment_count for record in data]
    pdf_count = [record.pdf_count for record in data]
    # Return the data as a JSON response
    return jsonify(dates=dates, malicious=malicious_counts, suspicious=suspicious_counts, clean=clean_counts, url_duration=url_duration, body_duration=body_duration, attachment_duration=attachment_duration, pdf_duration=pdf_duration, url_count=url_count, body_count=body_count, attachment_count=attachment_count, pdf_count=pdf_count)

@app.route('/reports/<filename>')
def reports(filename):
    return send_from_directory('reports', filename)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data

        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password, password):
            user_session = UserSession()
            user_session.id = user.id
            login_user(user_session)
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html', form=form)

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    form = SignupForm()
    if form.validate_on_submit():
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if password != confirm_password:
            flash('Passwords do not match. Please try again.', 'error')
            return render_template('signup.html')

        hashed_password = generate_password_hash(password)

        new_user = User(username=username, email=username ,password=hashed_password, role='user')
        db.session.add(new_user)
        db.session.commit()

        flash('You have successfully signed up!', 'success')
        return redirect(url_for('login'))

    return render_template('signup.html', form=form)

@app.route('/profile_update', methods=['GET', 'POST'])
@login_required
def profile_update():
    Profile_form = UpdateProfileForm()
    if Profile_form.validate_on_submit():
        user = current_user 
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')

        user.username = username
        user.email = email
        if password:
            user.password = generate_password_hash(password)
        db.session.commit()

        flash('Your profile was successfully updated!', 'success')

        return redirect(request.referrer or url_for('index'))

    return redirect(request.referrer or url_for('index'))


@app.route('/delete-reports', methods=['POST'])
@admin_required
def delete_reports():
    reports_dir = 'reports'
    data = request.get_json()
    report_ids = data.get('reportIds', [])

    if not report_ids:
        return jsonify({'success': False, 'message': 'No report IDs provided.'}), 400

    for report_id in report_ids:
        print(reports_dir, report_id)
        file_path = os.path.join(reports_dir, report_id)
        if os.path.exists(file_path):
            os.remove(file_path)
        else:
            return jsonify({'success': False, 'message': f'Report {report_id} not found.'}), 404

    return jsonify({'success': True, 'message': 'Reports deleted successfully.'})

@app.route('/delete-users', methods=['POST'])
@admin_required
def delete_users():
    data = request.get_json()
    if data is None:
        return jsonify({'success': False, 'message': 'Invalid JSON payload.'}), 400

    user_ids = data.get('userIds', [])
    if not user_ids:
        return jsonify({'success': False, 'message': 'No user IDs provided.'}), 400

    for user_id in user_ids:
        user = User.query.filter_by(id=user_id).first()
        if user:
            db.session.delete(user)
            db.session.commit()
        else:
            return jsonify({'success': False, 'message': f'User {user_id} not found.'}), 404

    return jsonify({'success': True, 'message': 'Users deleted successfully.'})

@app.route('/delete-tips', methods=['POST'])
@admin_required
def delete_tips():
    data = request.get_json()
    tip_ids = data.get('tipIds', [])
    if not tip_ids:
        return jsonify({'success': False, 'message': 'No tip IDs provided.'}), 400

    for tip_id in tip_ids:
        tip = tips.query.filter_by(id=tip_id).first()
        if tip:
            db.session.delete(tip)
            db.session.commit()
        else:
            return jsonify({'success': False, 'message': f'Tip {tip_id} not found.'}), 404

    return jsonify({'success': True, 'message': 'Tips deleted successfully.'})


@app.route('/tips', methods=['GET', 'POST'])
@admin_required
def get_tips():
    tips_list = tips.query.all()
    tips_data = [{'id': tip.id, 'content': tip.content} for tip in tips_list]
    update_tip_form = UpdateTipForm()
    add_tip_form = AddTipForm()

    if request.method == 'POST':
        form_type = request.form.get('form_type')
        if form_type == 'update_tip' and update_tip_form.validate_on_submit():
            print("update tip")
            tip_id = request.form.get('id')
            print(tip_id)
            content = request.form.get('content')
            tip = tips.query.filter_by(id=tip_id).first()
            if tip:
                tip.content = content
                db.session.commit()
                flash('Tip updated successfully.', 'success')
                return redirect(url_for('get_tips'))
            else:
                flash('Tip not found.', 'danger')
        elif form_type == 'add_tip' and add_tip_form.validate_on_submit():
            print("add tip")
            content = request.form.get('content')
            new_tip = tips(content=content)
            db.session.add(new_tip)
            db.session.commit()
            flash('Tip added successfully.', 'success')
            return redirect(url_for('get_tips'))

    return render_template('tips.html', tips=tips_data, update_tip_form=update_tip_form, add_tip_form=add_tip_form)


@app.route('/blocked_emails', methods=['GET', 'POST'])
@admin_required
def blocked_emails():
    reports_dir = ['reports']
    reports = []

    for dir in reports_dir:
        report_files = os.listdir(dir)
        for report_file in report_files:
            if os.path.isfile(os.path.join(dir, report_file)):
                with open(os.path.join(dir, report_file), 'rb') as file:
                    reader = PdfReader(file)
                    metadata = reader.metadata
                    status = metadata.get('/Creator', '')
                
                    if status is None or status.lower() == "(unspecified)":
                        keywords = metadata.get('/Keywords', [])
                        if isinstance(keywords, str):
                            keywordlist = keywords.split(', ')
                        else:
                            keywordlist = keywords
                        scantype = keywordlist[0]
                        result = keywordlist[1]

                        if scantype.lower() == 'email' and (result.lower() == 'malicious' or result == 'suspicious'):
                            reports.append({
                                'filename': report_file,
                                'generatedby': scantype,
                                'result': result,
                                'subject': metadata.get('/Subject', ''),
                                'emailid': metadata.get('/Producer', ''),
                            })

    if request.method == 'POST':
        data = request.get_json()
        print(data)
        emailid = data.get('email_id', None)

        if emailid:
            send_email(emailid, app)
            for report in reports:
                if report['emailid'] == emailid:
                    filename = report['filename']
                    file_path = os.path.join('reports', filename)
                    with open(file_path, 'rb') as file:
                        reader = PdfReader(file)
                        metadata = reader.metadata

                        new_metadata = metadata.copy()
                        new_metadata['/Creator'] = 'approved'

                        writer = PdfWriter()
                        writer.append_pages_from_reader(reader)
                        writer.add_metadata(new_metadata)

                        with open(file_path, 'wb') as file:
                            writer.write(file)

            return jsonify({'success': True, 'message': 'Email sent and metadata updated successfully.'})
        else:
            return jsonify({'success': False, 'message': 'Email not found.'}), 404

    csrf_token = generate_csrf()

    return render_template('blocked_emails.html', reports=reports, csrf_token=csrf_token)

@app.route('/blacklist_email')
@admin_required
def blacklist_email():
    blacklist = Blacklist.query.all()
    emails = [email.email for email in blacklist]
    return jsonify(emails)

@app.route('/delete-blacklist', methods=['POST'])
@admin_required
def delete_blacklist():
    data = request.get_json()
    email = data.get('item', None)
    if email:
        email = Blacklist.query.filter_by(email=email).first()
        db.session.delete(email)
        db.session.commit()
        return jsonify({'success': True, 'message': 'Email deleted successfully.'})
    return jsonify({'success': False, 'message': 'Email not found.'}), 404

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.errorhandler(404)
def page_not_found(e):
    return render_template('error.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('error.html'), 500

@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html'), 403

# Run the Flask application
if __name__ == '__main__':
    scanning_thread = threading.Thread(target=start_scanning, args=(app,))
    scanning_thread.daemon = True
    scanning_thread.start()

    
    app.run(host="0.0.0.0")
    # app.run(debug=True, use_reloader=True)