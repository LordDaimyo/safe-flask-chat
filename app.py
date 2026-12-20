"""
Задание 6 — БЕЗОПАСНАЯ версия чата (защита от Stored XSS).

Запуск:
    python app.py runserver

Приложение поднимается на http://127.0.0.1:5001/

Демо-пользователь: demo / demo12345

Та же полезная нагрузка, что и в vul.py (вставить в поле "Сообщение"):
    <img src=x onerror="alert('XSS: ' + document.cookie)">

Здесь сообщение выводится обычной подстановкой Jinja2 `{{ msg.text }}`
БЕЗ фильтра `|safe`, поэтому автоэкранирование Jinja2 включено:
символы <, >, ", ', & превращаются в HTML-сущности (&lt;, &gt; и т.д.),
браузер отображает payload как текст, а не выполняет его как код.
"""
import os
import sys

from flask import Flask, render_template_string, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import json

app = Flask(__name__)
app.secret_key = 'change_this_to_secure_random_value'

DATA_FILE = os.path.join(os.path.dirname(__file__), 'data', 'users_safe.json')


def load_users():
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, 'r', encoding='utf-8') as f:
        return json.load(f)


def save_users(users):
    with open(DATA_FILE, 'w', encoding='utf-8') as f:
        json.dump(users, f, ensure_ascii=False, indent=2)


LOGIN_HTML = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Вход — Chat (SAFE)</title>
    <style>
        body { font-family: Arial, sans-serif; background:#f4f4f9; display:flex;
               justify-content:center; align-items:center; height:100vh; margin:0; }
        .box { background:#fff; padding:2rem; border-radius:8px; width:100%; max-width:350px;
               box-shadow:0 4px 6px rgba(0,0,0,.1); }
        input { width:100%; padding:.5rem; margin-bottom:1rem; box-sizing:border-box; }
        button { width:100%; padding:.75rem; background:#007bff; color:#fff; border:none;
                 border-radius:4px; cursor:pointer; }
        .flash { padding:.5rem; margin-bottom:1rem; border-radius:4px; background:#f8d7da; color:#721c24; }
        .badge { background:#28a745; color:#fff; padding:.2rem .6rem; border-radius:4px; font-size:.8rem; }
    </style>
</head>
<body>
  <div class="box">
    <h2>Вход <span class="badge">SAFE</span></h2>
    {% with messages = get_flashed_messages() %}
      {% for m in messages %}<div class="flash">{{ m }}</div>{% endfor %}
    {% endwith %}
    <form method="POST">
      <input type="text" name="username" placeholder="Имя пользователя" required>
      <input type="password" name="password" placeholder="Пароль" required>
      <button type="submit">Войти</button>
    </form>
    <p style="text-align:center"><a href="{{ url_for('register') }}">Регистрация</a></p>
    <p style="text-align:center;color:#888">demo / demo12345</p>
  </div>
</body>
</html>
"""

REGISTER_HTML = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Регистрация — Chat (SAFE)</title>
    <style>
        body { font-family: Arial, sans-serif; background:#f4f4f9; display:flex;
               justify-content:center; align-items:center; height:100vh; margin:0; }
        .box { background:#fff; padding:2rem; border-radius:8px; width:100%; max-width:350px;
               box-shadow:0 4px 6px rgba(0,0,0,.1); }
        input { width:100%; padding:.5rem; margin-bottom:1rem; box-sizing:border-box; }
        button { width:100%; padding:.75rem; background:#28a745; color:#fff; border:none;
                 border-radius:4px; cursor:pointer; }
        .flash { padding:.5rem; margin-bottom:1rem; border-radius:4px; background:#f8d7da; color:#721c24; }
    </style>
</head>
<body>
  <div class="box">
    <h2>Регистрация</h2>
    {% with messages = get_flashed_messages() %}
      {% for m in messages %}<div class="flash">{{ m }}</div>{% endfor %}
    {% endwith %}
    <form method="POST">
      <input type="text" name="username" placeholder="Имя пользователя" required minlength="3">
      <input type="password" name="password" placeholder="Пароль" required minlength="6">
      <button type="submit">Зарегистрироваться</button>
    </form>
    <p style="text-align:center"><a href="{{ url_for('login') }}">Уже есть аккаунт?</a></p>
  </div>
</body>
</html>
"""

# Сообщение выводится обычной подстановкой `{{ msg.text }}` — БЕЗ `|safe`.
# Jinja2 автоматически экранирует HTML-спецсимволы -> XSS не срабатывает.
CHAT_HTML = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Чат (SAFE)</title>
    <style>
        body { font-family: Arial, sans-serif; background:#f4f4f9; margin:0; padding:0;
               display:flex; justify-content:center; align-items:center; height:100vh; }
        .chat-box { background:#fff; padding:2rem; border-radius:8px; width:100%; max-width:500px;
                    height:80vh; display:flex; flex-direction:column;
                    box-shadow:0 4px 6px rgba(0,0,0,.1); }
        .chat-header { display:flex; justify-content:space-between; align-items:center;
                       border-bottom:1px solid #eee; padding-bottom:1rem; margin-bottom:1rem; }
        .badge { background:#28a745; color:#fff; padding:.2rem .6rem; border-radius:4px; font-size:.8rem; }
        .btn-logout { background:#dc3545; color:#fff; padding:.4rem .8rem; border-radius:4px;
                      text-decoration:none; font-size:.9rem; }
        .messages { flex-grow:1; overflow-y:auto; border:1px solid #eee; border-radius:4px;
                    padding:1rem; margin-bottom:1rem; background:#fafafa; }
        .message { margin-bottom:.8rem; padding:.5rem .8rem; border-radius:4px; background:#e9ecef;
                    word-break: break-word; }
        .chat-input-area { display:flex; gap:.5rem; }
        .chat-input-area input { flex-grow:1; padding:.5rem; border:1px solid #ccc; border-radius:4px; }
        .chat-input-area button { padding:.5rem 1rem; background:#007bff; color:#fff; border:none;
                                   border-radius:4px; cursor:pointer; }
    </style>
</head>
<body>
  <div class="chat-box">
    <div class="chat-header">
      <h2>Чат ({{ username }}) <span class="badge">SAFE</span></h2>
      <a href="{{ url_for('logout') }}" class="btn-logout">Выйти</a>
    </div>
    <div class="messages">
      {% if messages %}
        {% for msg in messages %}
          <div class="message">
            <strong>{{ msg.user }}:</strong> {{ msg.text }}
          </div>
        {% endfor %}
      {% else %}
        <p style="color:#888;text-align:center;margin-top:2rem;">Сообщений пока нет. Напишите первое!</p>
      {% endif %}
    </div>
    <form method="POST" action="{{ url_for('send') }}" class="chat-input-area">
      <input type="text" name="message" placeholder="Введите сообщение..." autocomplete="off" required>
      <button type="submit">Отправить</button>
    </form>
  </div>
</body>
</html>
"""


@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('chat'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            flash('Заполните все поля')
            return render_template_string(REGISTER_HTML)
        users = load_users()
        if username in users:
            flash('Пользователь уже существует')
            return render_template_string(REGISTER_HTML)
        users[username] = {"password": generate_password_hash(password)}
        save_users(users)
        flash('Регистрация прошла успешно. Войдите.')
        return redirect(url_for('login'))
    return render_template_string(REGISTER_HTML)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        users = load_users()
        user = users.get(username)
        if user and check_password_hash(user['password'], password):
            session['username'] = username
            return redirect(url_for('chat'))
        flash('Неверный логин или пароль')
        return render_template_string(LOGIN_HTML)
    return render_template_string(LOGIN_HTML)


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))


@app.route('/chat', methods=['GET'])
def chat():
    if 'username' not in session:
        return redirect(url_for('login'))
    messages = session.get('messages', [])
    return render_template_string(CHAT_HTML, username=session['username'], messages=messages)


@app.route('/send', methods=['POST'])
def send():
    if 'username' not in session:
        return redirect(url_for('login'))
    message = request.form.get('message', '')
    msgs = session.get('messages', [])
    msgs.append({"user": session['username'], "text": message})
    session['messages'] = msgs
    return redirect(url_for('chat'))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'runserver':
        app.run(debug=True, port=5001)
    else:
        print('Использование: python app.py runserver')
