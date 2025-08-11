from flask import Flask, request, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.utils import secure_filename
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import os, datetime
from encryption import encrypt_file, decrypt_file, generate_rsa_keys

app = Flask(__name__)
CORS(app)

# Secret key for sessions
app.secret_key = "super_secret_key"

# Database
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['UPLOAD_FOLDER'] = "uploads"

db = SQLAlchemy(app)

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

# ----------------- MODELS -----------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200))
    enc_session_key = db.Column(db.LargeBinary)
    nonce = db.Column(db.LargeBinary)
    tag = db.Column(db.LargeBinary)
    data = db.Column(db.LargeBinary)
    uploaded_at = db.Column(db.String(100))

with app.app_context():
    db.create_all()

# Generate keys & uploads folder
if not os.path.exists("keys/private.pem"):
    generate_rsa_keys()
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ----------------- AUTH ROUTES -----------------
@app.route("/register", methods=["POST"])
def register():
    data = request.json
    if User.query.filter_by(username=data['username']).first():
        return jsonify({"error": "Username already exists"}), 400
    hashed_pw = generate_password_hash(data['password'], method='sha256')
    new_user = User(username=data['username'], password=hashed_pw)
    db.session.add(new_user)
    db.session.commit()
    return jsonify({"message": "Registration successful"}), 201

@app.route("/login", methods=["POST"])
def login():
    data = request.json
    user = User.query.filter_by(username=data['username']).first()
    if not user or not check_password_hash(user.password, data['password']):
        return jsonify({"error": "Invalid credentials"}), 401
    login_user(user)
    return jsonify({"message": "Login successful"}), 200

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return jsonify({"message": "Logged out successfully"}), 200

# ----------------- FILE ROUTES -----------------
@app.route("/api/files", methods=["GET"])
@login_required
def list_files():
    files = File.query.all()
    return jsonify({"files": [{"id": f.id, "filename": f.filename, "uploaded_at": f.uploaded_at} for f in files]})

@app.route("/api/upload", methods=["POST"])
@login_required
def upload_file():
    file = request.files['file']
    if not file:
        return jsonify({"error": "No file"}), 400

    filename = secure_filename(file.filename)
    file_data = file.read()
    enc_session_key, nonce, tag, ciphertext = encrypt_file(file_data)

    new_file = File(
        filename=filename,
        enc_session_key=enc_session_key,
        nonce=nonce,
        tag=tag,
        data=ciphertext,
        uploaded_at=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    db.session.add(new_file)
    db.session.commit()
    return jsonify({"message": "File uploaded successfully!"})

@app.route("/api/download/<int:file_id>", methods=["GET"])
@login_required
def download_file(file_id):
    file = File.query.get(file_id)
    if not file:
        return jsonify({"error": "File not found"}), 404

    decrypted_data = decrypt_file(file.enc_session_key, file.nonce, file.tag, file.data)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    with open(filepath, "wb") as f:
        f.write(decrypted_data)

    return send_file(filepath, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)
