from flask import Flask, render_template, request, jsonify
import face_recognition
import cv2
import pytesseract
import numpy as np
import os
from werkzeug.utils import secure_filename
import joblib
import re
import contextlib
import sqlite3
from utils import login_required, set_session
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from create_database import setup_database
from flask import (
    Flask, render_template, 
    request, session, redirect
)


app = Flask(__name__)
UPLOAD_FOLDER = 'static/uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)
    
database = "users.db"
setup_database(name=database)

app.secret_key = 'xpSm7p5bgJY8rNoBjGWiz5yjxM-NEBlW6SIBI62OkLc='

# Verhoeff algorithm tables
mult = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
perm = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]

def validate_aadhar(aadharNum):
    try:
        i = len(aadharNum)
        j = 0
        x = 0
        while i > 0:
            i -= 1
            x = mult[x][perm[(j % 8)][int(aadharNum[i])]]
            j += 1
        return x == 0
    except (ValueError, IndexError):
        return False

@app.route("/predict2", methods=["GET", "POST"])
def predict2():
    if request.method == "POST":
        if "file" not in request.files:
            return jsonify({"error": "No file uploaded"}), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({"error": "No selected file"}), 400

        file_path = "uploaded.jpg"
        file.save(file_path)

        # Process the image
        img = cv2.imread(file_path)
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        text = pytesseract.image_to_string(gray)

        # Find digits from the OCR output
        digits = re.findall(r'\d{4}\s?\d{4}\s?\d{4}', text)
        aadhar_number = ''.join(digits[0].split()) if digits else ""

        if len(aadhar_number) == 12 and validate_aadhar(aadhar_number):
            return render_template("predict2.html", aadhar_number=aadhar_number, message="Valid Aadhar Number")
        else:
            return render_template("predict2.html", aadhar_number=aadhar_number, message="Invalid or Fake Aadhar Number")
    return render_template("predict2.html", aadhar_number=None, message=None)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/predict')
def predict():
    return render_template('predict.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')

    # Set data to variables
    username = request.form.get('username')
    password = request.form.get('password')
    
    # Attempt to query associated user data
    query = 'select username, password, email from users where username = :username'

    with contextlib.closing(sqlite3.connect(database)) as conn:
        with conn:
            account = conn.execute(query, {'username': username}).fetchone()

    if not account: 
        return render_template('login.html', error='Username does not exist')

    # Verify password
    try:
        ph = PasswordHasher()
        ph.verify(account[1], password)
    except VerifyMismatchError:
        return render_template('login.html', error='Incorrect password')

    # Check if password hash needs to be updated
    if ph.check_needs_rehash(account[1]):
        query = 'update set password = :password where username = :username'
        params = {'password': ph.hash(password), 'username': account[0]}

        with contextlib.closing(sqlite3.connect(database)) as conn:
            with conn:
                conn.execute(query, params)

    # Set cookie for user session
    set_session(
        username=account[0], 
        email=account[2], 
        remember_me='remember-me' in request.form
    )
    
    return redirect('/predict2')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')
    
    # Store data to variables 
    password = request.form.get('password')
    confirm_password = request.form.get('confirm-password')
    username = request.form.get('username')
    email = request.form.get('email')

    # Verify data
    if len(password) < 8:
        return render_template('register.html', error='Your password must be 8 or more characters')
    if password != confirm_password:
        return render_template('register.html', error='Passwords do not match')
    if not re.match(r'^[a-zA-Z0-9]+$', username):
        return render_template('register.html', error='Username must only be letters and numbers')
    if not 3 < len(username) < 26:
        return render_template('register.html', error='Username must be between 4 and 25 characters')

    query = 'select username from users where username = :username;'
    with contextlib.closing(sqlite3.connect(database)) as conn:
        with conn:
            result = conn.execute(query, {'username': username}).fetchone()
    if result:
        return render_template('register.html', error='Username already exists')

    # Create password hash
    pw = PasswordHasher()
    hashed_password = pw.hash(password)

    query = 'insert into users(username, password, email) values (:username, :password, :email);'
    params = {
        'username': username,
        'password': hashed_password,
        'email': email
    }

    with contextlib.closing(sqlite3.connect(database)) as conn:
        with conn:
            result = conn.execute(query, params)

    # We can log the user in right away since no email verification
    set_session( username=username, email=email)
    return redirect('/')

@app.route("/about")
def about():
    return render_template("about.html")

@app.route('/verify', methods=['POST'])
def verify():
    try:
        # Check Aadhaar image
        if 'aadhar_image' not in request.files:
            return jsonify({'status': 'fail', 'reason': 'No Aadhaar image uploaded'})
        aadhar_file = request.files['aadhar_image']
        if aadhar_file.filename == '':
            return jsonify({'status': 'fail', 'reason': 'Empty Aadhaar image filename'})

        aadhar_filename = secure_filename(aadhar_file.filename)
        aadhar_path = os.path.join(app.config['UPLOAD_FOLDER'], aadhar_filename)
        aadhar_file.save(aadhar_path)

        # Check Webcam image
        if 'webcam_image' not in request.files:
            return jsonify({'status': 'fail', 'reason': 'No webcam image received'})
        webcam_file = request.files['webcam_image']
        webcam_bytes = np.frombuffer(webcam_file.read(), np.uint8)
        webcam_image = cv2.imdecode(webcam_bytes, cv2.IMREAD_COLOR)

        # Face detection
        face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')

        # Aadhaar face
        aadhaar_image = cv2.imread(aadhar_path)
        aadhaar_gray = cv2.cvtColor(aadhaar_image, cv2.COLOR_BGR2GRAY)
        aadhaar_faces = face_cascade.detectMultiScale(aadhaar_gray, scaleFactor=1.1, minNeighbors=5)

        if len(aadhaar_faces) == 0:
            return jsonify({'status': 'fail', 'reason': 'No face found in Aadhaar image'})

        x, y, w, h = aadhaar_faces[0]
        padding = 20
        x = max(0, x - padding)
        y = max(0, y - padding)
        w += 2 * padding
        h += 2 * padding
        aadhaar_crop = aadhaar_image[y:y+h, x:x+w]
        aadhaar_crop = cv2.resize(aadhaar_crop, (150, 150)) if min(aadhaar_crop.shape[:2]) < 100 else aadhaar_crop
        aadhaar_rgb = cv2.cvtColor(aadhaar_crop, cv2.COLOR_BGR2RGB)
        aadhaar_encodings = face_recognition.face_encodings(aadhaar_rgb)

        if len(aadhaar_encodings) == 0:
            return jsonify({'status': 'fail', 'reason': 'Face not clear in Aadhaar image'})

        aadhaar_encoding = aadhaar_encodings[0]

        # Webcam face
        webcam_gray = cv2.cvtColor(webcam_image, cv2.COLOR_BGR2GRAY)
        webcam_faces = face_cascade.detectMultiScale(webcam_gray, scaleFactor=1.1, minNeighbors=5)

        if len(webcam_faces) == 0:
            return jsonify({'status': 'fail', 'reason': 'No face detected in webcam image'})

        x2, y2, w2, h2 = webcam_faces[0]
        x2 = max(0, x2 - padding)
        y2 = max(0, y2 - padding)
        w2 += 2 * padding
        h2 += 2 * padding
        webcam_crop = webcam_image[y2:y2+h2, x2:x2+w2]
        webcam_crop = cv2.resize(webcam_crop, (150, 150)) if min(webcam_crop.shape[:2]) < 100 else webcam_crop
        webcam_rgb = cv2.cvtColor(webcam_crop, cv2.COLOR_BGR2RGB)
        webcam_encodings = face_recognition.face_encodings(webcam_rgb)

        if len(webcam_encodings) == 0:
            return jsonify({'status': 'fail', 'reason': 'Face not clear in webcam image'})

        webcam_encoding = webcam_encodings[0]

        # Compare
        match = bool(face_recognition.compare_faces([aadhaar_encoding], webcam_encoding, tolerance=0.4)[0])
        distance = face_recognition.face_distance([aadhaar_encoding], webcam_encoding)[0]
        confidence = 1 - distance

        if confidence > 0.51:
            return jsonify({
                'status': 'success',
                'match': True,
                'confidence': f"{confidence:.2f}"
            })
        else:
            return jsonify({
                'status': 'success',
                'match': False,
                'confidence': f"{confidence:.2f}"
            })


    except Exception as e:
        return jsonify({'status': 'fail', 'reason': f'Internal Error: {str(e)}'})
    
if __name__ == '__main__':
    app.run(debug=True)
