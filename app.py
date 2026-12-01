
import os
import secrets
import socket
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Flask, flash, redirect, render_template, request,
    send_from_directory, url_for
)
from flask_login import (
    LoginManager, UserMixin, current_user, login_required,
    login_user, logout_user
)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


app = Flask(__name__)

# Docker container identification
CONTAINER_ID = socket.gethostname()
CONTAINER_HOSTNAME = socket.gethostname()

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "local-development-only-change-me"
)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///local.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = os.environ.get(
    "UPLOAD_FOLDER", "uploads"
)
app.config["MAX_CONTENT_LENGTH"] = int(
    os.environ.get("MAX_CONTENT_LENGTH", 20 * 1024 * 1024)
)

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

ALLOWED_EXTENSIONS = {
    "pdf", "png", "jpg", "jpeg", "gif", "txt", "csv",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip"
}


# -----------------------------------
# Container information
# -----------------------------------

@app.get("/container-info")
def container_info():
    return {
        "application": "Python Form Upload",
        "status": "Running",
        "container_id": CONTAINER_ID,
        "container_hostname": CONTAINER_HOSTNAME
    }


# -----------------------------------
# Database models
# -----------------------------------

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class UploadedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(255), unique=True, nullable=False)
    content_type = db.Column(db.String(150))
    size = db.Column(db.BigInteger, nullable=False)
    uploaded_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    user_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False
    )
    user = db.relationship(
        "User", backref=db.backref("uploads", lazy=True)
    )


# -----------------------------------
# Login management
# -----------------------------------

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# -----------------------------------
# Helper functions
# -----------------------------------

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def initialize_database():
    with app.app_context():
        db.create_all()

        username = os.environ.get("ADMIN_USERNAME", "admin")
        password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")

        if db.session.scalar(
            select(User).where(User.username == username)
        ) is None:
            user = User(username=username)
            user.set_password(password)
            db.session.add(user)

            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()


# -----------------------------------
# Home page
# -----------------------------------

@app.get("/")
@login_required
def index():
    uploads = db.session.scalars(
        select(UploadedFile)
        .where(UploadedFile.user_id == current_user.id)
        .order_by(UploadedFile.uploaded_at.desc())
    ).all()

    return render_template(
        "index.html",
        uploads=uploads,
        container_id=CONTAINER_ID,
        container_hostname=CONTAINER_HOSTNAME
    )


# -----------------------------------
# Registration
# -----------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(username) < 3 or len(username) > 80:
            flash("Username must be between 3 and 80 characters.", "danger")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")

        elif password != confirm_password:
            flash("Passwords do not match.", "danger")

        elif db.session.scalar(
            select(User).where(User.username == username)
        ) is not None:
            flash("That username is already taken. Choose another one.", "danger")

        else:
            user = User(username=username)
            user.set_password(password)
            db.session.add(user)

            try:
                db.session.commit()

            except IntegrityError:
                db.session.rollback()
                flash("That username is already taken. Choose another one.", "danger")

            else:
                flash("Your account has been created. Please log in.", "success")
                return redirect(url_for("login"))

    return render_template("register.html")


# -----------------------------------
# Login
# -----------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = db.session.scalar(
            select(User).where(User.username == username)
        )

        if user and user.check_password(password):
            login_user(user)
            flash("Welcome back.", "success")
            return redirect(url_for("index"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


# -----------------------------------
# Logout
# -----------------------------------

@app.post("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# -----------------------------------
# File upload
# -----------------------------------

@app.post("/upload")
@login_required
def upload():
    file = request.files.get("file")

    if not file or not file.filename:
        flash("Choose a file before uploading.", "warning")
        return redirect(url_for("index"))

    safe_name = secure_filename(file.filename)

    if not safe_name or not allowed_file(safe_name):
        flash("That file type is not allowed.", "danger")
        return redirect(url_for("index"))

    stored_name = secrets.token_hex(16) + "_" + safe_name

    upload_dir = Path(app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)

    destination = upload_dir / stored_name

    try:
        file.save(destination)

        db.session.add(
            UploadedFile(
                original_name=safe_name,
                stored_name=stored_name,
                content_type=file.mimetype,
                size=destination.stat().st_size,
                user_id=current_user.id
            )
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        destination.unlink(missing_ok=True)
        app.logger.exception("File upload failed")
        flash("Upload failed. Check application logs.", "danger")
        return redirect(url_for("index"))

    flash("File uploaded successfully.", "success")
    return redirect(url_for("index"))


# -----------------------------------
# File download
# -----------------------------------

@app.get("/download/<int:file_id>")
@login_required
def download(file_id):
    record = db.session.get(UploadedFile, file_id)

    if record is None or record.user_id != current_user.id:
        flash("File not found.", "danger")
        return redirect(url_for("index"))

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        record.stored_name,
        as_attachment=True,
        download_name=record.original_name
    )


# -----------------------------------
# File size error
# -----------------------------------

@app.errorhandler(413)
def too_large(_error):
    flash(
        "File is too large. Maximum allowed size is 20 MB.",
        "danger"
    )

    return redirect(
        url_for("index" if current_user.is_authenticated else "login")
    )


# -----------------------------------
# Initialize database
# -----------------------------------

initialize_database()
