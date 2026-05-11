from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'threaturl-inspector-secret-2024'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///threaturl.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ─── Models ───────────────────────────────────────────────────────────────────

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scans = db.relationship('ScanHistory', backref='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(2048), nullable=False)
    risk_score = db.Column(db.Integer, default=0)
    verdict = db.Column(db.String(20), default='Safe')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)


# ─── Auth Routes ──────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json()
        username = data.get('username', '').strip()
        password = data.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            return jsonify({'success': True})
        return jsonify({'success': False, 'message': 'Invalid credentials'})
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        data = request.get_json()
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '')
        if User.query.filter_by(username=username).first():
            return jsonify({'success': False, 'message': 'Username already exists'})
        if User.query.filter_by(email=email).first():
            return jsonify({'success': False, 'message': 'Email already registered'})
        if len(password) < 6:
            return jsonify({'success': False, 'message': 'Password must be at least 6 characters'})
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        session['user_id'] = user.id
        session['username'] = user.username
        return jsonify({'success': True})
    return render_template('register.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ─── Protected Routes ─────────────────────────────────────────────────────────

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


@app.route('/dashboard')
@login_required
def dashboard():
    user_id = session['user_id']
    recent_scans = ScanHistory.query.filter_by(user_id=user_id)\
        .order_by(ScanHistory.scanned_at.desc()).limit(10).all()
    total_scans = ScanHistory.query.filter_by(user_id=user_id).count()
    threats = ScanHistory.query.filter_by(user_id=user_id)\
        .filter(ScanHistory.verdict.in_(['Malicious', 'Suspicious'])).count()
    safe = ScanHistory.query.filter_by(user_id=user_id)\
        .filter_by(verdict='Safe').count()
    return render_template('dashboard.html',
                           username=session['username'],
                           recent_scans=recent_scans,
                           total_scans=total_scans,
                           threats=threats,
                           safe=safe)


@app.route('/scanner')
@login_required
def scanner():
    return render_template('scanner.html', username=session['username'])


@app.route('/history')
@login_required
def history():
    user_id = session['user_id']
    scans = ScanHistory.query.filter_by(user_id=user_id)\
        .order_by(ScanHistory.scanned_at.desc()).all()
    return render_template('history.html', username=session['username'], scans=scans)


@app.route('/about')
@login_required
def about():
    return render_template('about.html', username=session['username'])


# ─── API ──────────────────────────────────────────────────────────────────────

@app.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    from utils.analyzer import analyze_url
    data = request.get_json()
    url = data.get('url', '').strip()
    vt_api_key = data.get('vt_api_key', '').strip()

    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    result = analyze_url(url, vt_api_key=vt_api_key if vt_api_key else None)

    # Save to history
    scan = ScanHistory(
        url=url,
        risk_score=result['risk_score'],
        verdict=result['verdict'],
        user_id=session['user_id']
    )
    db.session.add(scan)
    db.session.commit()

    return jsonify(result)


@app.route('/api/stats')
@login_required
def api_stats():
    user_id = session['user_id']
    scans = ScanHistory.query.filter_by(user_id=user_id).all()
    verdicts = {'Safe': 0, 'Suspicious': 0, 'Malicious': 0}
    for s in scans:
        if s.verdict in verdicts:
            verdicts[s.verdict] += 1
    return jsonify(verdicts)


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
