from datetime import datetime, timedelta

from flask import Flask, render_template, request, session, redirect, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
app = Flask(__name__)
app.secret_key = 'your-secret-key-here'

def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

limiter = Limiter(
    key_func = get_remote_address,
    default_limits = ["200 per day", "50 per hour"]
)
limiter.init_app(app)

# ---------------- Decorators ---------------- #

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'admin':
            return "Access Denied", 403
        return f(*args, **kwargs)
    return decorated_function




# ---------------- Routes ---------------- #

@app.route('/')
def home():
    return redirect(url_for('login'))
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():

    if session.get('logged_in'):
        return redirect(url_for('home_page'))

    error = None

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        if user:
            # 🔒 Check lockout
            if user['lockout_until']:
                lock_time = datetime.fromisoformat(user['lockout_until'])
                if datetime.utcnow() < lock_time:
                    remaining = int((lock_time - datetime.utcnow()).total_seconds() / 60)
                    conn.close()
                    return render_template('login.html',
                        error=f'Account locked. Try again in {remaining} minutes.')

            # 🔑 Check password
            if check_password_hash(user['password'], password):

                # Reset attempts
                conn.execute(
                    'UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?',
                    (user['id'],)
                )
                conn.commit()
                conn.close()

                session['logged_in'] = True
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['role'] = user['role']

                return redirect(url_for('home_page'))

            else:
                # زيادة المحاولات
                attempts = user['failed_attempts'] + 1

                if attempts >= 5:
                    lock_time = datetime.utcnow() + timedelta(minutes=15)

                    conn.execute(
                        'UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?',
                        (attempts, lock_time.isoformat(), user['id'])
                    )

                    conn.commit()
                    conn.close()

                    return render_template('login.html',
                        error='Account locked for 15 minutes.')

                else:
                    conn.execute(
                        'UPDATE users SET failed_attempts = ? WHERE id = ?',
                        (attempts, user['id'])
                    )
                    conn.commit()
                    conn.close()

                    return render_template('login.html',
                        error=f'Wrong password. {5 - attempts} attempts left.')

        conn.close()
        error = 'Invalid username or password!'

    return render_template('login.html', error=error)
@app.route('/register', methods=['GET', 'POST'])
def register():
    if session.get('logged_in'):
        return redirect(url_for('home_page'))
    error = " "
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = 'user'  # Default role

        conn = get_db_connection()
        existing_user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        if existing_user:
            error = 'Username already exists!'
        else:
            conn.execute(
                'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
                (username, generate_password_hash(password), role)
            )
            conn.commit()
            conn.close()
            return redirect(url_for('login'))

    return render_template('register.html', error=error)

@app.route('/home')
@login_required
def home_page():
    username = session.get('username')
    return render_template('homePage.html', username=username)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ---------------- Admin ---------------- #

@app.route('/admin/dashboard')
@login_required
@admin_required
def admin_dashboard():
    username = session.get('username')
    return render_template('admin.html', username=username)

# ---------------- Run ---------------- #

if __name__ == '__main__':
    app.run(debug=True)