import math
import sqlite3
import hashlib
from datetime import datetime, timedelta, timezone
from collections import Counter
from functools import wraps
from flask import Flask, jsonify, render_template_string, request, redirect, url_for, session, flash
import jwt

app = Flask(__name__)
app.secret_key = "cyber_quest_crypto_super_secret_key"

YOUR_FIRST_NAME = "Вадим"
YOUR_LAST_NAME = "Гарасим"
YOUR_GROUP_NUMBER = 5
JWT_SECRET = "VadymHarasym"
JWT_ALGORITHM = "HS256"
LAB_USERS = (
    (4, "Возьний", "Михайло"),
    (YOUR_GROUP_NUMBER, YOUR_LAST_NAME, YOUR_FIRST_NAME),
    (6, "Гонтарь", "Маркіян"),
)

UKR_LOWER = 'абвгґдеєжзиіїйклмнопрстуфхцчшщьюя'
UKR_UPPER = 'АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ'


def init_db():
    with sqlite3.connect("database.db") as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        cursor.execute("DELETE FROM users WHERE id IN (10, 11, 12)")
        for user_id, username, first_name in LAB_USERS:
            cursor.execute(
                """
                INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    username = excluded.username,
                    password_hash = excluded.password_hash
                """,
                (user_id, username, sha256_password(first_name)),
            )
        conn.commit()


def sha256_password(password):
    """Повертає SHA-256 без солі згідно з умовою лабораторної."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def find_user(username):
    with sqlite3.connect("database.db") as conn:
        return conn.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def create_jwt(user_id, username):
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=user_id)
    return jwt.encode(
        {"login": username, "id": user_id, "exp": expires_at},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def jwt_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        authorization = request.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return jsonify(error="Потрібен Bearer token"), 401
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            return jsonify(error="Термін дії токена завершився"), 401
        except jwt.InvalidTokenError:
            return jsonify(error="Недійсний JWT token"), 401
        return view(payload, *args, **kwargs)

    return wrapped_view


init_db()

def caesar_char(char, shift):
    if char in UKR_LOWER:
        idx = UKR_LOWER.index(char)
        return UKR_LOWER[(idx + shift) % len(UKR_LOWER)]
    elif char in UKR_UPPER:
        idx = UKR_UPPER.index(char)
        return UKR_UPPER[(idx + shift) % len(UKR_UPPER)]
    elif char.isalpha():
        base = ord('A') if char.isupper() else ord('a')
        return chr(base + (ord(char) - base + shift) % 26)
    return char


def caesar_encrypt(text, shift):
    return ''.join(caesar_char(c, shift) for c in text)


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


def frequency_analysis(cipher_text):
    """Частотний криптоаналіз: зіставлення найчастішої літери з 'О' (індекс 18)"""
    clean_text = [c.lower() for c in cipher_text if c.lower() in UKR_LOWER]
    total_letters = len(clean_text)
    if total_letters == 0:
        return None

    counts = Counter(clean_text)
    most_common_letter, max_count = counts.most_common(1)[0]
    cipher_idx = UKR_LOWER.index(most_common_letter)
    target_idx = UKR_LOWER.index('о')  # індекс 18

    predicted_shift = (cipher_idx - target_idx) % len(UKR_LOWER)
    decrypted_guess = caesar_decrypt(cipher_text, predicted_shift)

    stats = []
    for letter, cnt in counts.most_common(10):
        freq_pct = round((cnt / total_letters) * 100, 2)
        stats.append({
            "letter": letter.upper(),
            "count": cnt,
            "freq": freq_pct
        })

    return {
        "total_letters": total_letters,
        "most_common_letter": most_common_letter.upper(),
        "max_count": max_count,
        "predicted_shift": predicted_shift,
        "decrypted_text": decrypted_guess,
        "top_stats": stats
    }


def horizontal_encrypt(text, col_count):
    padded = text.ljust(math.ceil(len(text) / col_count) * col_count, ' ')
    rows = [padded[i:i + col_count] for i in range(0, len(padded), col_count)]
    encrypted = [row if i % 2 == 0 else row[::-1] for i, row in enumerate(rows)]
    return "".join(encrypted)


def horizontal_decrypt(cipher_text, col_count):
    rows = [cipher_text[i:i + col_count] for i in range(0, len(cipher_text), col_count)]
    decrypted = [row if i % 2 == 0 else row[::-1] for i, row in enumerate(rows)]
    return "".join(decrypted).rstrip()


def vertical_encrypt(text, col_count):
    padded = text.ljust(math.ceil(len(text) / col_count) * col_count, ' ')
    matrix = [padded[i:i + col_count] for i in range(0, len(padded), col_count)]
    encrypted = ["".join(matrix[r][c] for r in range(len(matrix))) for c in range(col_count)]
    return "".join(encrypted)


def vertical_decrypt(cipher_text, col_count):
    row_count = len(cipher_text) // col_count
    columns = [cipher_text[i:i + row_count] for i in range(0, len(cipher_text), row_count)]
    matrix = ['' for _ in range(row_count)]
    for r in range(row_count):
        matrix[r] = "".join(columns[c][r] for c in range(col_count))
    return "".join(matrix).rstrip()


def combined_encrypt(text, col_count, keyword):
    key_order = sorted(list(enumerate(keyword)), key=lambda x: x[1])
    row_count = math.ceil(len(text) / col_count)
    padded_text = text.ljust(row_count * col_count, ' ')
    matrix = [padded_text[i:i + col_count] for i in range(0, len(padded_text), col_count)]
    encrypted = ["".join(row[orig_index] for row in matrix) for orig_index, _ in key_order]
    return "".join(encrypted)


def combined_decrypt(cipher_text, col_count, keyword):
    key_order = sorted(list(enumerate(keyword)), key=lambda x: x[1])
    row_count = len(cipher_text) // col_count
    columns = {}
    current_idx = 0
    for orig_index, _ in key_order:
        columns[orig_index] = cipher_text[current_idx:current_idx + row_count]
        current_idx += row_count
    matrix = ['' for _ in range(row_count)]
    for r in range(row_count):
        matrix[r] = "".join(columns[c][r] for c in range(col_count))
    return "".join(matrix).rstrip()

AUTH_TEMPLATE = """
<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <title>CYBER LAB // {{ 'ВХІД' if mode == 'login' else 'АКРЕЙДАЦІЯ' }}</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@600;800&family=Rajdhani:wght@500;700&display=swap" rel="stylesheet">
    <style>
        body {
            background: radial-gradient(circle at center, #0a0f1d 0%, #030712 100%);
            color: #00f2fe;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            font-family: 'Rajdhani', sans-serif;
            overflow: hidden;
        }
        .cyber-panel {
            width: 100%;
            max-width: 440px;
            background: rgba(13, 20, 36, 0.9);
            border: 2px solid #00f2fe;
            border-radius: 16px;
            box-shadow: 0 0 35px rgba(0, 242, 254, 0.35), inset 0 0 15px rgba(0, 242, 254, 0.15);
            position: relative;
        }
        .cyber-title {
            font-family: 'Orbitron', sans-serif;
            letter-spacing: 2px;
            text-shadow: 0 0 10px #00f2fe;
        }
        .form-control {
            background-color: #050b14;
            border: 1px solid #1e3a5f;
            color: #fff;
            font-size: 1.05rem;
        }
        .form-control:focus {
            background-color: #050b14;
            border-color: #00f2fe;
            color: #fff;
            box-shadow: 0 0 10px #00f2fe;
        }
        .btn-cyber {
            background: linear-gradient(90deg, #00f2fe 0%, #4facfe 100%);
            border: none;
            color: #050b14;
            font-weight: 800;
            font-family: 'Orbitron', sans-serif;
            letter-spacing: 1px;
            box-shadow: 0 0 15px rgba(0, 242, 254, 0.5);
            transition: all 0.3s;
        }
        .btn-cyber:hover {
            transform: translateY(-2px);
            box-shadow: 0 0 25px rgba(0, 242, 254, 0.8);
            color: #000;
        }
    </style>
</head>
<body>
<div class="cyber-panel p-4 p-md-5">
    <div class="text-center mb-4">
        <h2 class="cyber-title text-uppercase m-0">{{ 'Terminal Access' if mode == 'login' else 'Create Identity' }}</h2>
        <small class="text-white-50">CYBERNETIC CRYPTOGRAPHY LAB // SYSTEM V2.4</small>
    </div>

    {% with messages = get_flashed_messages(with_categories=true) %}
      {% if messages %}
        {% for category, msg in messages %}
          <div class="alert alert-{{ 'danger' if category == 'danger' else 'info' }} bg-dark border-{{ 'danger' if category == 'danger' else 'info' }} text-white py-2 small">{{ msg }}</div>
        {% endfor %}
      {% endif %}
    {% endwith %}

    <form method="POST">
        <div class="mb-3">
            <label class="form-label text-white-50">ОПЕРАТИВНИЙ ПСЕВДОНІМ (USERNAME)</label>
            <input type="text" name="username" class="form-control" autocomplete="off" required placeholder="Введіть позивний...">
        </div>
        <div class="mb-4">
            <label class="form-label text-white-50">СЕКРЕТНИЙ ПАРОЛЬ (HASHED VIA SHA-256)</label>
            <input type="password" name="password" class="form-control" required placeholder="••••••••">
        </div>
        <button type="submit" class="btn btn-cyber w-100 py-2">{{ 'ІНІЦІАЛІЗАЦІЯ ВХОДУ' if mode == 'login' else 'ЗАРЕЄСТРУВАТИ ПРОФІЛЬ' }}</button>
    </form>

    <div class="text-center mt-4">
        {% if mode == 'login' %}
            <small class="text-muted">Немає доступу до бази? <a href="{{ url_for('register') }}" class="text-decoration-none text-info">Створити обліковий запис</a></small>
        {% else %}
            <small class="text-muted">Профіль активовано? <a href="{{ url_for('login') }}" class="text-decoration-none text-info">Увійти в термінал</a></small>
        {% endif %}
    </div>
</div>
</body>
</html>
"""

MAIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <title>CYBERPUNK LAB // ВАРТА КРИПТОГРАФІЇ</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Rajdhani:wght@500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --neon-blue: #00f2fe;
            --neon-pink: #ff007f;
            --neon-green: #00ff88;
            --panel-bg: rgba(14, 21, 37, 0.85);
            --border-glow: rgba(0, 242, 254, 0.25);
        }
        body {
            background-color: #060b14;
            background-image: 
                linear-gradient(rgba(0, 242, 254, 0.03) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0, 242, 254, 0.03) 1px, transparent 1px);
            background-size: 30px 30px;
            color: #d1d5db;
            font-family: 'Rajdhani', sans-serif;
            min-height: 100vh;
        }
        h1, h2, h3, h4, h5, .brand-font {
            font-family: 'Orbitron', sans-serif;
            letter-spacing: 1px;
        }
        .cyber-card {
            background: var(--panel-bg);
            border: 1px solid var(--border-glow);
            border-radius: 12px;
            backdrop-filter: blur(8px);
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.5);
            transition: all 0.2s ease-in-out;
        }
        .cyber-card:hover {
            border-color: rgba(0, 242, 254, 0.5);
        }
        .neon-text-blue { color: var(--neon-blue); text-shadow: 0 0 10px rgba(0,242,254,0.6); }
        .neon-text-pink { color: var(--neon-pink); text-shadow: 0 0 10px rgba(255,0,127,0.6); }
        .neon-text-green { color: var(--neon-green); text-shadow: 0 0 10px rgba(0,255,136,0.6); }

        .form-control, .form-select {
            background-color: #030712 !important;
            border: 1px solid #1f2937 !important;
            color: #f3f4f6 !important;
            font-size: 1.05rem;
        }
        .form-control:focus {
            border-color: var(--neon-blue) !important;
            box-shadow: 0 0 10px rgba(0,242,254,0.4) !important;
        }
        .btn-neon-blue {
            background: linear-gradient(135deg, #00f2fe 0%, #0099ff 100%);
            color: #000;
            font-weight: 700;
            font-family: 'Orbitron', sans-serif;
            border: none;
        }
        .btn-neon-pink {
            background: linear-gradient(135deg, #ff007f 0%, #aa00ff 100%);
            color: #fff;
            font-weight: 700;
            font-family: 'Orbitron', sans-serif;
            border: none;
        }
        .btn-neon-green {
            background: linear-gradient(135deg, #00ff88 0%, #00aa50 100%);
            color: #000;
            font-weight: 700;
            font-family: 'Orbitron', sans-serif;
            border: none;
        }
        .output-box {
            background: #030712;
            border-left: 3px solid var(--neon-blue);
            color: #5eead4;
            font-family: 'Courier New', Courier, monospace;
            padding: 12px;
            border-radius: 4px;
            word-break: break-all;
        }
        .nav-pills .nav-link {
            color: #9ca3af;
            border-radius: 6px;
            margin-right: 8px;
            border: 1px solid transparent;
        }
        .nav-pills .nav-link.active {
            background-color: rgba(0, 242, 254, 0.15);
            border-color: var(--neon-blue);
            color: var(--neon-blue);
            box-shadow: 0 0 10px rgba(0,242,254,0.2);
        }
        .progress-bar-neon {
            background: linear-gradient(90deg, #00f2fe, #00ff88);
        }
    </style>
</head>
<body>
<div class="container-fluid py-4 px-md-5">
    <!-- Header / Status Bar -->
    <div class="cyber-card p-3 mb-4 d-flex justify-content-between align-items-center flex-wrap gap-2">
        <div class="d-flex align-items-center">
            <i class="bi bi-shield-shaded fs-2 neon-text-blue me-3"></i>
            <div>
                <h4 class="m-0 brand-font neon-text-blue">CRYPTOLAB PROTOCOL // LAB #1</h4>
                <small class="text-white-50">Шифр Цезаря | Частотний Аналізатор | Перестановки</small>
            </div>
        </div>
        <div class="d-flex align-items-center gap-3">
            <span class="badge bg-dark border border-info text-info px-3 py-2">
                <i class="bi bi-person-fill-gear me-1"></i> ОПЕРАТОР: <b>{{ username }}</b>
            </span>
            <span class="badge bg-dark border border-success text-success px-3 py-2">
                <i class="bi bi-check-circle-fill me-1"></i> PASSWORDS: HASHED (SHA-256)
            </span>
            <a href="{{ url_for('logout') }}" class="btn btn-outline-danger btn-sm">
                <i class="bi bi-power me-1"></i> ВИЙТИ
            </a>
        </div>
    </div>

    <div class="row g-4">
        <!-- БЛОК 1: ШИФР ЦЕЗАРЯ (Шифрування / Дешифрування) -->
        <div class="col-lg-6">
            <div class="cyber-card p-4 h-100">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <h5 class="neon-text-blue m-0"><i class="bi bi-terminal-split me-2"></i>МОДУЛЬ ЦЕЗАРЯ</h5>
                    <span class="badge bg-primary">33 СИМВОЛИ (UA)</span>
                </div>

                <ul class="nav nav-pills mb-3" role="tablist">
                    <li class="nav-item">
                        <button class="nav-link {{ 'active' if active_tab != 'caesar_dec' else '' }}" data-bs-toggle="pill" data-bs-target="#tab-c-enc">
                            <i class="bi bi-lock-fill me-1"></i> ЗАШИФРУВАТИ
                        </button>
                    </li>
                    <li class="nav-item">
                        <button class="nav-link {{ 'active' if active_tab == 'caesar_dec' else '' }}" data-bs-toggle="pill" data-bs-target="#tab-c-dec">
                            <i class="bi bi-unlock-fill me-1"></i> РОЗШИФРУВАТИ
                        </button>
                    </li>
                </ul>

                <div class="tab-content">
                    <!-- Зашифрувати -->
                    <div class="tab-pane fade {{ 'show active' if active_tab != 'caesar_dec' else '' }}" id="tab-c-enc">
                        <form method="POST">
                            <input type="hidden" name="action" value="caesar_enc">
                            <div class="mb-3">
                                <label class="form-label text-white-50">Вхідне повідомлення (Відкритий текст):</label>
                                <input type="text" name="text" class="form-control" placeholder="Введіть фразу для шифру..." value="{{ c_enc_in or 'Гарасим Вадим' }}" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label text-white-50">Ключ зсуву K (1-32):</label>
                                <input type="number" name="shift" class="form-control" min="1" max="32" value="{{ c_enc_shift or 3 }}" required>
                            </div>
                            <button type="submit" class="btn btn-neon-blue w-100 py-2">
                                <i class="bi bi-cpu-fill me-1"></i> ЗАПУСТИТИ ШИФРУВАННЯ
                            </button>
                        </form>
                        {% if c_enc_res %}
                            <div class="mt-3">
                                <span class="text-white-50 small">ШИФРОТЕКСТ (CIPHERTEXT):</span>
                                <div class="output-box mt-1 fs-5">{{ c_enc_res }}</div>
                            </div>
                        {% endif %}
                    </div>

                    <!-- Розшифрувати -->
                    <div class="tab-pane fade {{ 'show active' if active_tab == 'caesar_dec' else '' }}" id="tab-c-dec">
                        <form method="POST">
                            <input type="hidden" name="action" value="caesar_dec">
                            <div class="mb-3">
                                <label class="form-label text-white-50">Зашифроване повідомлення:</label>
                                <input type="text" name="text" class="form-control" placeholder="Вставте криптограму..." value="{{ c_dec_in or '' }}" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label text-white-50">Відомий ключ зсуву K:</label>
                                <input type="number" name="shift" class="form-control" min="1" max="32" value="{{ c_dec_shift or 3 }}" required>
                            </div>
                            <button type="submit" class="btn btn-neon-blue w-100 py-2">
                                <i class="bi bi-key-fill me-1"></i> ДЕШИФРУВАТИ КЛЮЧЕМ
                            </button>
                        </form>
                        {% if c_dec_res %}
                            <div class="mt-3">
                                <span class="text-white-50 small">ДЕШИФРОВАНИЙ ТЕКСТ (PLAINTEXT):</span>
                                <div class="output-box mt-1 fs-5 text-warning">{{ c_dec_res }}</div>
                            </div>
                        {% endif %}
                    </div>
                </div>
            </div>
        </div>

        <!-- БЛОК 2: КІБЕР-ДЕКОДЕР (Частотний аналіз) -->
        <div class="col-lg-6">
            <div class="cyber-card p-4 h-100">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <h5 class="neon-text-green m-0"><i class="bi bi-activity me-2"></i>ЧАСТОТНИЙ ДЕКОДЕР</h5>
                    <span class="badge bg-success">Евристика літери 'О'</span>
                </div>
                <p class="text-white-50 small">Злам шифротексту без відомого ключа на основі частотного розподілу літер української мови.</p>

                <form method="POST">
                    <input type="hidden" name="action" value="freq_analysis">
                    <div class="mb-3">
                        <label class="form-label text-white-50">Перехоплена криптограма:</label>
                        <textarea name="cipher_text" rows="3" class="form-control" placeholder="Вставте перехоплений шифротекст..." required>{{ freq_input or 'ДАФИНЦШЕИЮЯЗЩШФЬИТЧИВЮЯШХСЯЯЗВИЇШЧШЮФЬСПЄСПИЇОЛРПЧИЦРЗФЬРІИЇЇШЛСЯИФСЦРЇЧЄШЦАСЇШЧШІСХЗЧИЮДАФИНЧИЮЮИЦРВЧМЦИУШЙШЧСЛМЇСЛЯШЙШЕШЇШЧШЮФЬСПЄ' }}</textarea>
                    </div>
                    <button type="submit" class="btn btn-neon-green w-100 py-2">
                        <i class="bi bi-lightning-charge-fill me-1"></i> ЗЛАМАТИ ТА ОБЧИСЛИТИ КЛЮЧ
                    </button>
                </form>

                {% if freq_res %}
                <div class="mt-3 p-3 bg-dark border border-success rounded">
                    <div class="d-flex justify-content-between mb-2">
                        <span>Символів: <b>{{ freq_res.total_letters }}</b></span>
                        <span>Пік: <b class="text-warning">{{ freq_res.most_common_letter }}</b> ({{ freq_res.max_count }} разів)</span>
                        <span class="text-info">Обчислений K: <b>{{ freq_res.predicted_shift }}</b></span>
                    </div>

                    <div class="mb-3">
                        <span class="text-white-50 small">ВІДНОВЛЕНЕ ПОВІДОМЛЕННЯ:</span>
                        <div class="output-box mt-1 text-light">{{ freq_res.decrypted_text }}</div>
                    </div>

                    <div class="small text-white-50 mb-1">Спектральний аналіз частот (Топ-6 літер):</div>
                    <div class="row g-2">
                        {% for item in freq_res.top_stats[:6] %}
                        <div class="col-6">
                            <div class="d-flex justify-content-between small">
                                <span>Літера <b>{{ item.letter }}</b></span>
                                <span>{{ item.freq }}%</span>
                            </div>
                            <div class="progress" style="height: 6px; background-color: #111827;">
                                <div class="progress-bar progress-bar-neon" style="width: {{ item.freq * 4 }}%;"></div>
                            </div>
                        </div>
                        {% endfor %}
                    </div>
                </div>
                {% endif %}
            </div>
        </div>

        <!-- БЛОК 3: ШИФРИ ПЕРЕСТАНОВКИ -->
        <div class="col-12">
            <div class="cyber-card p-4">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <h5 class="neon-text-pink m-0"><i class="bi bi-grid-3x3-gap-fill me-2"></i>МАТРИЧНІ ПЕРЕСТАНОВКИ</h5>
                    <span class="badge bg-danger">ЗМІЙКА / ВЕРТИКАЛЬ / КЛЮЧОВЕ СЛОВО</span>
                </div>

                <form method="POST">
                    <input type="hidden" name="action" value="perm">
                    <div class="row g-3">
                        <div class="col-md-6">
                            <label class="form-label text-white-50">Текст для матричного шифру:</label>
                            <input type="text" name="perm_text" class="form-control" value="{{ perm_text or 'Прикладна математика' }}" required>
                        </div>
                        <div class="col-md-3">
                            <label class="form-label text-white-50">Ширина (стовпці):</label>
                            <input type="number" name="col_width" class="form-control" min="2" max="10" value="{{ col_width or 4 }}" required>
                        </div>
                        <div class="col-md-3">
                            <label class="form-label text-white-50">Ключове слово:</label>
                            <input type="text" name="keyword" class="form-control" value="{{ keyword or 'ШИФР' }}" required>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-neon-pink mt-3 w-100 py-2">
                        <i class="bi bi-shuffle me-1"></i> ЗГЕНЕРУВАТИ МАТРИЧНІ ТРАНСПОЗИЦІЇ
                    </button>
                </form>

                {% if perm_res %}
                <div class="row g-3 mt-2">
                    <div class="col-md-4">
                        <div class="p-3 bg-dark border border-secondary rounded">
                            <div class="text-info fw-bold mb-2">1. ГОРИЗОНТАЛЬНА (ЗМІЙКА):</div>
                            <span class="text-white-50 small">Cipher:</span>
                            <div class="output-box mb-2">{{ perm_res.enc_h }}</div>
                            <span class="text-white-50 small">Plain:</span>
                            <div class="text-muted small">{{ perm_res.dec_h }}</div>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="p-3 bg-dark border border-secondary rounded">
                            <div class="text-info fw-bold mb-2">2. ВЕРТИКАЛЬНА:</div>
                            <span class="text-white-50 small">Cipher:</span>
                            <div class="output-box mb-2">{{ perm_res.enc_v }}</div>
                            <span class="text-white-50 small">Plain:</span>
                            <div class="text-muted small">{{ perm_res.dec_v }}</div>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="p-3 bg-dark border border-secondary rounded">
                            <div class="text-info fw-bold mb-2">3. КОМБІНОВАНА (КЛЮЧ '{{ keyword }}'):</div>
                            <span class="text-white-50 small">Cipher:</span>
                            <div class="output-box mb-2 text-warning">{{ perm_res.enc_cb }}</div>
                            <span class="text-white-50 small">Plain:</span>
                            <div class="text-muted small">{{ perm_res.dec_cb }}</div>
                        </div>
                    </div>
                </div>
                {% endif %}
            </div>
        </div>
    </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if not username or not password:
            flash("Всі поля обов'язкові!", "danger")
            return render_template_string(AUTH_TEMPLATE, mode="register")

        hashed_pwd = sha256_password(password)

        with sqlite3.connect("database.db") as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, hashed_pwd),
                )
                conn.commit()
                flash("Акредитація успішна! Виконайте вхід у термінал.", "info")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Позивний вже зайнятий іншим оператором!", "danger")

    return render_template_string(AUTH_TEMPLATE, mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = find_user(username)
        if user and user[2] == sha256_password(password):
            session["user"] = username
            flash(
                f"Користувач {username} успішно авторизований на localhost/login.",
                "success",
            )
        else:
            flash("Доступ відхилено! Невірний псевдонім або пароль.", "danger")

    return render_template_string(AUTH_TEMPLATE, mode="login")


@app.route("/api/login", methods=["POST"])
def api_login():
    """Видає JWT для Postman: {"login": "...", "password": "..."}."""
    data = request.get_json(silent=True) or request.form
    username = str(data.get("login", data.get("username", ""))).strip()
    password = str(data.get("password", ""))
    user = find_user(username)
    if not user or user[2] != sha256_password(password):
        return jsonify(error="Невірний логін або пароль"), 401

    token = create_jwt(user[0], user[1])
    return jsonify(
        token=token,
        token_type="Bearer",
        login=user[1],
        id=user[0],
        expires_in_minutes=user[0],
    )


@app.route("/api/protected")
@jwt_required
def api_protected(payload):
    return jsonify(
        message="Доступ до захищеного шляху дозволено.",
        login=payload["login"],
        id=payload["id"],
    )


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
def index():
    if "user" not in session:
        return redirect(url_for("login"))

    c_enc_res, c_enc_in, c_enc_shift = None, None, None
    c_dec_res, c_dec_in, c_dec_shift = None, None, None
    freq_res, freq_input = None, None
    perm_res, perm_text, col_width, keyword = None, None, None, None
    active_tab = "caesar_enc"

    if request.method == "POST":
        action = request.form.get("action")

        if action == "caesar_enc":
            c_enc_in = request.form.get("text", "")
            c_enc_shift = int(request.form.get("shift", 3))
            c_enc_res = caesar_encrypt(c_enc_in, c_enc_shift)
            active_tab = "caesar_enc"

        elif action == "caesar_dec":
            c_dec_in = request.form.get("text", "")
            c_dec_shift = int(request.form.get("shift", 3))
            c_dec_res = caesar_decrypt(c_dec_in, c_dec_shift)
            active_tab = "caesar_dec"

        elif action == "freq_analysis":
            freq_input = request.form.get("cipher_text", "")
            freq_res = frequency_analysis(freq_input)

        elif action == "perm":
            perm_text = request.form.get("perm_text", "")
            col_width = int(request.form.get("col_width", 4))
            keyword = request.form.get("keyword", "ШИФР")

            perm_res = {
                "enc_h": horizontal_encrypt(perm_text, col_width),
                "dec_h": horizontal_decrypt(horizontal_encrypt(perm_text, col_width), col_width),
                "enc_v": vertical_encrypt(perm_text, col_width),
                "dec_v": vertical_decrypt(vertical_encrypt(perm_text, col_width), col_width),
                "enc_cb": combined_encrypt(perm_text, col_width, keyword),
                "dec_cb": combined_decrypt(combined_encrypt(perm_text, col_width, keyword), col_width, keyword)
            }

    return render_template_string(
        MAIN_TEMPLATE,
        username=session["user"],
        c_enc_res=c_enc_res, c_enc_in=c_enc_in, c_enc_shift=c_enc_shift,
        c_dec_res=c_dec_res, c_dec_in=c_dec_in, c_dec_shift=c_dec_shift,
        active_tab=active_tab,
        freq_res=freq_res, freq_input=freq_input,
        perm_res=perm_res, perm_text=perm_text, col_width=col_width, keyword=keyword
    )


if __name__ == "__main__":
    app.run(port=5000, debug=True)
