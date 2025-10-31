# app.py
from flask import (
    Flask, request, render_template, redirect, flash, url_for, jsonify, session,
    send_file
)
import os
import pyodbc
from werkzeug.security import generate_password_hash, check_password_hash
from azure.storage.blob import BlobServiceClient, ContainerClient
from io import BytesIO
import datetime
import time
import zipfile
import logging
from werkzeug.utils import secure_filename
from time import sleep


# ---------- Basic config ----------
app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = os.getenv('SECRET_KEY', 'bks_key')

# Limit upload size (e.g. 50MB)
app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('MAX_CONTENT_LENGTH_BYTES', 50 * 1024 * 1024))

# Allowed extensions (update as required)
ALLOWED_EXTENSIONS = set(os.getenv('ALLOWED_EXTENSIONS', 'txt,pdf,jpg,jpeg,png,zip,docx,xlsx').split(','))

# ---------- Azure Blob Storage config (prefer env) ----------
AZURE_BLOB_CONN_STR = os.getenv('AZURE_BLOB_CONN_STR', None)
AZURE_BLOB_CONTAINER = os.getenv('AZURE_BLOB_CONTAINER', 'uploads')


# Azure Blob Storage connection
connect_str = "BlobEndpoint=https://ncloudstore.blob.core.windows.net/;QueueEndpoint=https://ncloudstore.queue.core.windows.net/;FileEndpoint=https://ncloudstore.file.core.windows.net/;TableEndpoint=https://ncloudstore.table.core.windows.net/;SharedAccessSignature=sv=2024-11-04&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2025-12-30T18:43:13Z&st=2025-10-26T10:28:13Z&spr=https,http&sig=ZBPrdr0WY3%2FrNmqft7QRxtZ7dzwotBQligPsKSR0fu0%3D"
container_name = "uploads"

# Initialize the BlobServiceClient
blob_service_client = BlobServiceClient.from_connection_string(connect_str)
container_client = blob_service_client.get_container_client(container_name)

# --- Azure SQL Connection (move secrets to env in real use) ---
server = 'ncloudsql.database.windows.net'
database = 'ncloud'
username = 'nipunsql'
password = 'Nipun123456789'

connection_string = (
    f"DRIVER={{ODBC Driver 18 for SQL Server}};"
    f"SERVER={server};DATABASE={database};UID={username};PWD={password};"
    f"Encrypt=yes;TrustServerCertificate=no;Connection Timeout=30;"
)

def get_db():
    """
    Returns a tuple (conn, cursor). Caller must close cursor and conn.
    """
    conn = pyodbc.connect(connection_string)
    cursor = conn.cursor()
    return conn, cursor

# ---------- Helpers ----------
def allowed_file(filename: str) -> bool:
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[-1].lower()
    return ext in ALLOWED_EXTENSIONS

# ---------- Routes ----------

@app.route('/')
def root():
    return redirect(url_for('signin'))

@app.route('/signin', methods=['GET'])
def signin():
    return render_template('signin.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'GET':
        return render_template('signup.html')

    first_name = request.form.get('firstName', '').strip()
    last_name = request.form.get('lastName', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '').strip()

    if not all([first_name, last_name, email, password]):
        flash("All fields are required.", "error")
        return redirect(url_for('signup'))

    password_hash = generate_password_hash(password)

    conn = cursor = None
    try:
        conn, cursor = get_db()
        cursor.execute("SELECT COUNT(*) FROM dbo.UserData WHERE Email = ?", (email,))
        row = cursor.fetchone()
        if row and row[0] > 0:
            flash("Email already registered. Please sign in.", "info")
            return redirect(url_for('signin'))

        cursor.execute(
            "INSERT INTO dbo.UserData (FirstName, LastName, Email, PasswordHash) VALUES (?, ?, ?, ?)",
            (first_name, last_name, email, password_hash)
        )
        conn.commit()
        flash("Account created successfully! Please sign in.", "success")
        return redirect(url_for('signin'))

    except Exception as e:
        logging.exception("Database error during signup: %s", e)
        flash("Database error occurred. Please try again later.", "error")
        return redirect(url_for('signup'))
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/dashboard')
def dashboard():
    if 'user_email' not in session:
        flash('Please log in first', 'error')
        return redirect(url_for('signin'))
    return render_template('dashboard.html')

@app.post('/api/login')
def login():
    data = request.get_json() or request.form
    email = data.get('email', '').strip()
    password = data.get('password', '').strip()

    if not email or not password:
        return jsonify({'success': False, 'message': 'Email and password are required'}), 400

    conn = cursor = None
    try:
        conn, cursor = get_db()
        cursor.execute("SELECT Email, PasswordHash FROM dbo.UserData WHERE Email = ?", (email,))
        row = cursor.fetchone()

        if not row:
            return jsonify({'success': False, 'message': 'Invalid email or password'}), 401

        stored_email, stored_hash = row

        if not check_password_hash(stored_hash, password):
            return jsonify({'success': False, 'message': 'Invalid email or password'}), 401

        session['user_email'] = stored_email
        return jsonify({'success': True, 'redirect': url_for('dashboard')})
    except Exception as e:
        logging.exception("Login error: %s", e)
        return jsonify({'success': False, 'message': 'Internal server error'}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route('/logout', methods=['GET', 'POST'])
def logout():
    # Clear all session data
    session.clear()
    
    # Additional security: set session to modified
    session.modified = True
    
    # Flash message after clearing session
    flash('Logged out successfully', 'info')

    if request.method == 'POST':
        return jsonify({'success': True, 'redirect': url_for('signin')})

    return redirect(url_for('signin'))

@app.route('/upload', methods=['POST'])
def upload_file():
    """
    Handles multiple file uploads to Azure Blob Storage and stores metadata in the database.
    """
    if 'file' not in request.files:
        return jsonify({"message": "No file part in the request"}), 400

    files = request.files.getlist('file')  # Retrieve multiple files for batch upload
    if not files:
        return jsonify({"message": "No selected files"}), 400

    uploaded_files = []
    failed_files = []

    for file in files:
        if file.filename == '':
            continue  # Skip empty filenames

        try:
            file_name = file.filename
            upload_time = datetime.datetime.now()

            # Upload file to Blob Storage
            blob_client = container_client.get_blob_client(file_name)
            blob_client.upload_blob(file, overwrite=True)

            # Insert file metadata into the database
            conn, cursor = get_db()
            cursor.execute("INSERT INTO FileMetadata (FileName, UploadTime) VALUES (?, ?)", (file_name, upload_time))
            conn.commit()
            uploaded_files.append(file_name)

        except Exception as e:
            failed_files.append(f"{file.filename}: {str(e)}")

        finally:
            if 'conn' in locals():
                conn.close()

    message = f"Files uploaded successfully: {', '.join(uploaded_files)}"
    if failed_files:
        message += f". Errors: {', '.join(failed_files)}"
    return jsonify({"message": message}), 200 if not failed_files else 207

@app.route('/get_uploads', methods=['GET'])
def get_uploads():
    """
    Retrieves all uploaded files from the database and returns as JSON.
    """
    try:
        for attempt in range(3):
            try:
                conn, cursor = get_db()
                cursor.execute("""
                    SELECT FileName,
                    CAST(UploadTime AT TIME ZONE 'UTC' AT TIME ZONE 'India Standard Time' AS datetime) AS UploadTimeIST
                    FROM FileMetadata ORDER BY UploadTime DESC
                """)
                uploads = [{"file_name": row[0], "upload_time": row[1].strftime("%Y-%m-%d %H:%M:%S")} for row in cursor.fetchall()]
                return jsonify(uploads=uploads), 200
            except Exception as db_error:
                if attempt == 2:
                    raise db_error
                sleep(1)
    except Exception as e:
        return jsonify(error=str(e)), 500
    finally:
        if 'conn' in locals():
            conn.close()

@app.route('/delete', methods=['POST'])
def delete_file():
    """
    Deletes specified files from Blob Storage and the database.
    """
    file_names = request.json.get('file_names')
    if not file_names:
        return jsonify({"message": "File names not provided"}), 400

    deleted_files = []
    errors = []
    try:
        for file_name in file_names:
            try:
                blob_client = container_client.get_blob_client(file_name)
                blob_client.delete_blob()

                conn, cursor = get_db()
                cursor.execute("DELETE FROM FileMetadata WHERE FileName = ?", (file_name,))
                conn.commit()
                deleted_files.append(file_name)
            except Exception as e:
                errors.append(f"Failed to delete {file_name}: {str(e)}")

        message = f"Files deleted successfully: {', '.join(deleted_files)}"
        if errors:
            message += f". Errors: {', '.join(errors)}"
        return jsonify({"message": message}), 200 if not errors else 207

    finally:
        if 'conn' in locals():
            conn.close()

@app.route('/download', methods=['POST'])
def download_files():
    """
    Downloads specified files from Blob Storage.
    - Single file: direct file download
    - Multiple files: ZIP format
    """
    file_names = request.json.get('file_names')
    if not file_names:
        return jsonify({"message": "File names not provided"}), 400

    try:
        if len(file_names) == 1:
            # Single file download
            file_name = file_names[0]
            blob_client = container_client.get_blob_client(file_name)
            file_data = BytesIO(blob_client.download_blob().readall())
            return send_file(file_data, as_attachment=True, download_name=file_name, mimetype='application/octet-stream')

        else:
            # Multiple files in a ZIP
            zip_buffer = BytesIO()
            with zipfile.ZipFile(zip_buffer, 'w') as zip_file:
                for file_name in file_names:
                    blob_client = container_client.get_blob_client(file_name)
                    file_data = blob_client.download_blob().readall()
                    zip_file.writestr(file_name, file_data)

            zip_buffer.seek(0)
            return send_file(zip_buffer, as_attachment=True, download_name="files.zip", mimetype='application/zip')

    except Exception as e:
        print(f"Download error: {e}")
        return jsonify({"message": "An error occurred while downloading the files."}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
