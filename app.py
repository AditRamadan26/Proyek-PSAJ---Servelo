import os
import sqlite3
import time
from datetime import datetime, date, timedelta
from functools import wraps
from dotenv import load_dotenv
from flask import Flask, render_template, redirect, url_for, request, session, flash, send_from_directory, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

# 1. Muat variabel dari file .env
load_dotenv()

app = Flask(__name__)

# 2. Ambil SECRET_KEY dari .env (Hentikan aplikasi jika tidak ditemukan)
app.secret_key = os.environ.get('secret_key')
if not app.secret_key:
    raise RuntimeError("KEAMANAN ERROR: 'secret_key' belum diatur di file .env!")

# Set durasi sesi permanen menjadi 10 menit
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=10)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
DB_PATH = os.path.join(BASE_DIR, 'aplikasi.db')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Subfolder standar yang digunakan oleh frontend
SUBFOLDERS = ['Materi', 'Pengumpulan_Tugas', 'Video']

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# -------------------------------------------------------------------------
# 🛡️ KEAMANAN UPLOAD FILE (BLACKLIST EKSTENSI)
# -------------------------------------------------------------------------
BLOCKED_EXTENSIONS = {
    'exe', 'bat', 'cmd', 'sh', 'php', 'phtml', 'php3', 'php4', 'php5', 'phps', 
    'py', 'pl', 'cgi', 'js', 'jar', 'vbs', 'scr', 'msi', 'com', 'htc', 'htm', 'html',
    'asp', 'aspx', 'jsp', 'dll', 'so', 'ps1'
}

def is_allowed_file(filename):
    """Memeriksa apakah file memiliki ekstensi yang aman (bukan eksekusi/skrip)."""
    if '.' not in filename:
        return True
    
    # Ambil ekstensi paling akhir
    ext = filename.rsplit('.', 1)[1].lower()
    
    # Cegah jika ekstensi termasuk dalam daftar terlarang
    if ext in BLOCKED_EXTENSIONS:
        return False
        
    return True

# 3. Ambil password plaintext dari .env lalu ubah menjadi hash
admin_plain_pass = os.environ.get('passwod_admin')
guru_plain_pass = os.environ.get('password_guru')

if not admin_plain_pass or not guru_plain_pass:
    raise RuntimeError("password guru dan password admin tidak teridentifikasi")

PASS_ADMIN_HASH = generate_password_hash(admin_plain_pass)
PASS_GURU_HASH = generate_password_hash(guru_plain_pass)

# Menyimpan status izin unggah siswa secara in-memory per mata pelajaran
izin_upload_mapel = {}
last_download_tracker = {}

# -------------------------------------------------------------------------
# 🔒 TRACKER BATAS LOGIN (RATE LIMITING)
# -------------------------------------------------------------------------
login_attempts = {}

def check_login_rate_limit():
    """Memeriksa apakah IP pengguna sedang diblokir karena terlalu banyak percobaan gagal."""
    ip = request.remote_addr
    now = time.time()
    
    if ip in login_attempts:
        data = login_attempts[ip]
        if data['lockout_until'] > now:
            sisa_detik = int(data['lockout_until'] - now)
            return False, f"Terbaru: Terlalu banyak percobaan login gagal! Coba lagi dalam {sisa_detik} detik."
        elif data['lockout_until'] != 0 and data['lockout_until'] <= now:
            login_attempts[ip] = {'attempts': 0, 'lockout_until': 0}
            
    return True, None

def record_failed_login():
    """Mencatat kegagalan login dan memberlakukan pemblokiran jika mencapai limit 7 kali."""
    ip = request.remote_addr
    now = time.time()
    
    if ip not in login_attempts:
        login_attempts[ip] = {'attempts': 1, 'lockout_until': 0}
    else:
        login_attempts[ip]['attempts'] += 1

    count = login_attempts[ip]['attempts']
    if count >= 7:
        login_attempts[ip]['lockout_until'] = now + 120
        return f"Terlalu banyak percobaan login! Anda diblokir sementara selama 2 menit."
    
    sisa = 7 - count
    return f"Password salah! Silakan coba lagi. (Sisa percobaan: {sisa})"

def reset_login_attempts():
    """Mereset catatan kegagalan jika berhasil login."""
    ip = request.remote_addr
    if ip in login_attempts:
        del login_attempts[ip]

# =========================================================================
# 🛡️ HELPER KEAMANAN & DEKORATOR OTENTIKASI
# =========================================================================

def login_required(role):
    """Dekorator fleksibel untuk memeriksa hak akses sesi berdasarkan peran."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if role == 'admin' and not session.get('is_admin'):
                flash('Silakan login sebagai Admin terlebih dahulu!', 'error')
                return redirect(url_for('admin_page'))
            elif role == 'guru' and not session.get('is_guru'):
                flash('Silakan login sebagai Guru terlebih dahulu!', 'error_guru')
                return redirect(url_for('guru_page'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def get_safe_path(nama_mapel, filename=""):
    """Memastikan path file aman dari celah Directory Traversal."""
    base_mapel = os.path.abspath(os.path.join(app.config['UPLOAD_FOLDER'], nama_mapel))
    if not base_mapel.startswith(os.path.abspath(app.config['UPLOAD_FOLDER'])):
        return None
    if filename:
        full_path = os.path.abspath(os.path.join(base_mapel, filename))
        if not full_path.startswith(base_mapel):
            return None
        return full_path
    return base_mapel


def init_db():
    """Inisialisasi tabel database statistik file, statistik harian, dan pengumuman."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama_mapel TEXT NOT NULL,
                filename TEXT NOT NULL,
                download_count INTEGER DEFAULT 0,
                preview_count INTEGER DEFAULT 0,
                UNIQUE(nama_mapel, filename)
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS daily_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama_mapel TEXT NOT NULL,
                tanggal DATE NOT NULL,
                views INTEGER DEFAULT 0,
                downloads INTEGER DEFAULT 0,
                UNIQUE(nama_mapel, tanggal)
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS pengumuman (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama_mapel TEXT NOT NULL,
                pesan TEXT NOT NULL,
                tanggal TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()

init_db()


def increment_stat_safe(nama_mapel, filename, stat_type):
    """Menambah statistik download/preview (total & harian) dengan jeda throttle 3 detik."""
    global last_download_tracker
    now = time.time()
    key = f"{nama_mapel}_{filename}_{stat_type}"
    
    if key in last_download_tracker and (now - last_download_tracker[key] < 3.0):
        return
    
    last_download_tracker[key] = now
    today_str = date.today().isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        
        # 1. Update Statistik File Individual
        cursor.execute('''
            INSERT OR IGNORE INTO file_stats (nama_mapel, filename, download_count, preview_count)
            VALUES (?, ?, 0, 0)
        ''', (nama_mapel, filename))

        if stat_type == 'download':
            cursor.execute('''
                UPDATE file_stats 
                SET download_count = download_count + 1 
                WHERE nama_mapel = ? AND filename = ?
            ''', (nama_mapel, filename))
        elif stat_type == 'preview':
            cursor.execute('''
                UPDATE file_stats 
                SET preview_count = preview_count + 1 
                WHERE nama_mapel = ? AND filename = ?
            ''', (nama_mapel, filename))

        # 2. Update Statistik Harian Per Mapel
        cursor.execute('''
            INSERT OR IGNORE INTO daily_stats (nama_mapel, tanggal, views, downloads)
            VALUES (?, ?, 0, 0)
        ''', (nama_mapel, today_str))

        if stat_type == 'preview':
            cursor.execute('''
                UPDATE daily_stats 
                SET views = views + 1 
                WHERE nama_mapel = ? AND tanggal = ?
            ''', (nama_mapel, today_str))
        elif stat_type == 'download':
            cursor.execute('''
                UPDATE daily_stats 
                SET downloads = downloads + 1 
                WHERE nama_mapel = ? AND tanggal = ?
            ''', (nama_mapel, today_str))

        conn.commit()


def get_file_stats(nama_mapel):
    """Mengambil data statistik download dan preview berdasarkan mapel."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT filename, download_count, preview_count FROM file_stats WHERE nama_mapel = ?', (nama_mapel,))
        rows = cursor.fetchall()

    return {row[0]: {'download': row[1], 'preview': row[2]} for row in rows}


def get_pengumuman(nama_mapel):
    """Mengambil daftar pengumuman berdasarkan mapel."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT pesan, tanggal FROM pengumuman WHERE nama_mapel = ? ORDER BY id DESC', (nama_mapel,))
        return cursor.fetchall()

# =========================================================================
# 📊 ROUTE STATISTIK DATA 7 HARI TERAKHIR & PER FILE
# =========================================================================

@app.route('/api/statistik/<nama_mapel>')
def api_statistik_mapel(nama_mapel):
    """API JSON statistik views dan downloads selama 7 hari terakhir serta data per file per folder."""
    kategori = request.args.get('kategori', 'Materi')
    if kategori not in SUBFOLDERS:
        kategori = 'Materi'

    today = date.today()
    dates_list = [(today - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
    
    data_map = {d: {'views': 0, 'downloads': 0} for d in dates_list}

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT tanggal, views, downloads 
            FROM daily_stats 
            WHERE nama_mapel = ? AND tanggal >= ?
            ORDER BY tanggal ASC
        ''', (nama_mapel, dates_list[0]))
        rows = cursor.fetchall()

    for row in rows:
        t_str, v_cnt, d_cnt = row[0], row[1], row[2]
        if t_str in data_map:
            data_map[t_str]['views'] = v_cnt
            data_map[t_str]['downloads'] = d_cnt

    # Tampilan tanggal yang rapi untuk grafik (contoh: '16 Aug')
    formatted_labels = [datetime.strptime(d, '%Y-%m-%d').strftime('%d %b') for d in dates_list]
    views_data = [data_map[d]['views'] for d in dates_list]
    downloads_data = [data_map[d]['downloads'] for d in dates_list]

    # Ambil Statistik Per File khusus untuk Kategori / Subfolder aktif
    file_labels = []
    file_views = []
    file_downloads = []

    sub_path = get_safe_path(nama_mapel, kategori)
    stats = get_file_stats(nama_mapel)

    if sub_path and os.path.exists(sub_path):
        files = [f for f in os.listdir(sub_path) if os.path.isfile(os.path.join(sub_path, f))]
        files.sort()
        for f in files:
            rel_filename = f"{kategori}/{f}"
            file_stat = stats.get(rel_filename, stats.get(f, {'download': 0, 'preview': 0}))
            file_labels.append(f)
            file_views.append(file_stat['preview'])
            file_downloads.append(file_stat['download'])

    return jsonify({
        'status': 'success',
        'kategori': kategori,
        'labels': formatted_labels,
        'views': views_data,
        'downloads': downloads_data,
        'per_file': {
            'labels': file_labels,
            'views': file_views,
            'downloads': file_downloads
        }
    })

# =========================================================================
# 🛠️ HELPER FILE & PEMPROSESAN LOGIK
# =========================================================================

def ensure_subfolders(mapel_path):
    """Memastikan subfolder utama (Materi, Pengumpulan_Tugas, Video) selalu tersedia."""
    for sub in SUBFOLDERS:
        sub_path = os.path.join(mapel_path, sub)
        os.makedirs(sub_path, exist_ok=True)


def get_grouped_files(nama_mapel):
    """Mengelompokkan file berdasarkan subfolder dan tanggal unggah untuk frontend."""
    grouped_data = {sub: {} for sub in SUBFOLDERS}
    mapel_path = get_safe_path(nama_mapel)
    
    if not mapel_path or not os.path.exists(mapel_path):
        return grouped_data

    ensure_subfolders(mapel_path)
    today = date.today()
    yesterday = today - timedelta(days=1)
    stats = get_file_stats(nama_mapel)

    for sub in SUBFOLDERS:
        sub_path = os.path.join(mapel_path, sub)
        if not os.path.exists(sub_path):
            continue
        file_list = [f for f in os.listdir(sub_path) if os.path.isfile(os.path.join(sub_path, f))]
        file_list.sort(key=lambda x: os.path.getmtime(os.path.join(sub_path, x)), reverse=True)

        for file in file_list:
            file_full_path = os.path.join(sub_path, file)
            mtime = os.path.getmtime(file_full_path)
            file_date = datetime.fromtimestamp(mtime).date()
            file_time_str = datetime.fromtimestamp(mtime).strftime('%H:%M')

            if file_date == today:
                date_label = "Hari Ini"
            elif file_date == yesterday:
                date_label = "Kemarin"
            else:
                date_label = file_date.strftime('%d %B %Y')

            if date_label not in grouped_data[sub]:
                grouped_data[sub][date_label] = []

            rel_filename = f"{sub}/{file}"
            file_stat = stats.get(rel_filename, stats.get(file, {'download': 0, 'preview': 0}))

            grouped_data[sub][date_label].append({
                'name': file,
                'subfolder': sub,
                'rel_path': rel_filename,
                'time': file_time_str,
                'preview_count': file_stat['preview'],
                'download_count': file_stat['download']
            })

    return grouped_data


def handle_upload(nama_mapel, role_name):
    """Fungsi umum untuk memproses unggahan file dengan filter ekstensi berbahaya."""
    files = request.files.getlist('file')
    subfolder = request.form.get('subfolder', 'Pengumpulan_Tugas' if role_name == 'Siswa' else 'Materi')
    custom_name = request.form.get('custom_filename', '').strip()

    target_dir = get_safe_path(nama_mapel, subfolder)
    if not target_dir:
        return jsonify({'status': 'error', 'message': 'Path tidak valid'}), 400

    os.makedirs(target_dir, exist_ok=True)
    uploaded_count = 0
    rejected_files = []

    for file in files:
        if file and file.filename != '':
            # 1. Validasi Ekstensi Berbahaya
            if not is_allowed_file(file.filename):
                rejected_files.append(file.filename)
                continue

            # 2. Penamaan Aman
            if len(files) == 1 and custom_name:
                original_ext = os.path.splitext(file.filename)[1]
                filename = secure_filename(custom_name + original_ext)
            else:
                filename = secure_filename(file.filename)

            # Re-check nama yang sudah disanitasi
            if not is_allowed_file(filename):
                rejected_files.append(file.filename)
                continue

            file.save(os.path.join(target_dir, filename))
            uploaded_count += 1

    if rejected_files:
        return jsonify({
            'status': 'error', 
            'message': f'File {", ".join(rejected_files)} ditolak karena mengandung ekstensi berbahaya (.exe, .php, .bat, dll.)'
        }), 400

    if uploaded_count > 0:
        flash(f'{uploaded_count} file berhasil diunggah ke {subfolder} oleh {role_name}!', 'success')
        return jsonify({'status': 'success', 'count': uploaded_count}), 200

    return jsonify({'status': 'error', 'message': 'File tidak valid'}), 400


def handle_delete(nama_mapel, filename, role_name):
    """Fungsi umum untuk memproses penghapusan tunggal."""
    file_path = get_safe_path(nama_mapel, filename)
    if file_path and os.path.exists(file_path):
        os.remove(file_path)
        flash(f'File "{filename}" berhasil dihapus oleh {role_name}!', 'success')
    else:
        flash('File tidak ditemukan atau path tidak valid!', 'error')


def handle_bulk_delete(nama_mapel, role_name):
    """Fungsi umum untuk memproses penghapusan massal."""
    data = request.get_json() or {}
    filenames = data.get('filenames', [])
    deleted_count = 0

    for filename in filenames:
        file_path = get_safe_path(nama_mapel, filename)
        if file_path and os.path.exists(file_path):
            os.remove(file_path)
            deleted_count += 1

    if deleted_count > 0:
        flash(f'{deleted_count} file berhasil dihapus oleh {role_name}!', 'success')
        return jsonify({'status': 'success', 'count': deleted_count}), 200

    return jsonify({'status': 'error', 'message': 'Tidak ada file yang dihapus'}), 400


def process_tambah_pengumuman(nama_mapel, redirect_endpoint):
    """Penambahan pengumuman mata pelajaran."""
    pesan_pengumuman = request.form.get('pesan', '').strip()
    if pesan_pengumuman:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('INSERT INTO pengumuman (nama_mapel, pesan) VALUES (?, ?)', (nama_mapel, pesan_pengumuman))
            conn.commit()
        flash('Pengumuman berhasil ditambahkan!', 'success')
    else:
        flash('Pengumuman tidak boleh kosong!', 'error')
    return redirect(url_for(redirect_endpoint, nama_mapel=nama_mapel))


def process_edit_pengumuman(nama_mapel, index_pengumuman, redirect_endpoint):
    """Perubahan pengumuman mata pelajaran."""
    pesan_baru = request.form.get('pesan', '').strip()
    if not pesan_baru:
        flash('Pesan pengumuman tidak boleh kosong!', 'error')
        return redirect(url_for(redirect_endpoint, nama_mapel=nama_mapel))

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM pengumuman WHERE nama_mapel = ? ORDER BY id DESC', (nama_mapel,))
        rows = cursor.fetchall()

        if 0 <= index_pengumuman < len(rows):
            target_id = rows[index_pengumuman][0]
            cursor.execute('UPDATE pengumuman SET pesan = ? WHERE id = ?', (pesan_baru, target_id))
            conn.commit()
            flash('Pengumuman berhasil diperbarui!', 'success')
        else:
            flash('Pengumuman tidak ditemukan!', 'error')

    return redirect(url_for(redirect_endpoint, nama_mapel=nama_mapel))


def process_hapus_pengumuman(nama_mapel, index_pengumuman, redirect_endpoint):
    """Penghapusan pengumuman mata pelajaran."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM pengumuman WHERE nama_mapel = ? ORDER BY id DESC', (nama_mapel,))
        rows = cursor.fetchall()
        
        if 0 <= index_pengumuman < len(rows):
            target_id = rows[index_pengumuman][0]
            cursor.execute('DELETE FROM pengumuman WHERE id = ?', (target_id,))
            conn.commit()
            flash('Pengumuman berhasil dihapus!', 'success')
        else:
            flash('Pengumuman tidak ditemukan!', 'error')
            
    return redirect(url_for(redirect_endpoint, nama_mapel=nama_mapel))


def get_daftar_mapel():
    """Mengambil daftar mata pelajaran dari folder uploads."""
    if not os.path.exists(app.config['UPLOAD_FOLDER']):
        return []
    daftar = [item for item in os.listdir(app.config['UPLOAD_FOLDER']) if os.path.isdir(os.path.join(app.config['UPLOAD_FOLDER'], item))]
    daftar.sort()
    return daftar

# =========================================================================
# 🏠 LANDING PAGE & STREAMING UMUM
# =========================================================================

@app.route('/')
def awal():
    return render_template('awal.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Anda telah keluar.', 'success')
    return redirect(url_for('awal'))


@app.route('/stream/<nama_mapel>/<path:filename>')
def stream_file(nama_mapel, filename):
    mapel_path = get_safe_path(nama_mapel)
    if not mapel_path:
        return "Access Denied", 403
    return send_from_directory(mapel_path, filename, as_attachment=False)


# =========================================================================
# ✏️ ROUTE EDIT PENGUMUMAN (DIPANGGIL OLEH MODAL FRONTEND)
# =========================================================================

@app.route('/edit_pengumuman/<nama_mapel>/<int:index_pengumuman>', methods=['POST'])
def edit_pengumuman_general(nama_mapel, index_pengumuman):
    """Route pemroses edit pengumuman dari modal frontend."""
    if session.get('is_admin'):
        return process_edit_pengumuman(nama_mapel, index_pengumuman, 'admin_detail_mapel')
    elif session.get('is_guru'):
        return process_edit_pengumuman(nama_mapel, index_pengumuman, 'guru_detail_mapel')
    else:
        flash('Anda tidak memiliki akses untuk mengubah pengumuman!', 'error')
        return redirect(url_for('siswa_detail_mapel', nama_mapel=nama_mapel))

# =========================================================================
# 👨‍💼 MENU ADMIN
# =========================================================================

@app.route('/login-admin')
def admin_page():
    return render_template('login_admin.html')


@app.route('/login', methods=['POST'])
def process_login():
    allowed, lock_message = check_login_rate_limit()
    if not allowed:
        flash(lock_message, 'error')
        return redirect(url_for('admin_page'))

    if check_password_hash(PASS_ADMIN_HASH, request.form.get('pass_admin', '')):
        reset_login_attempts()
        session.permanent = True  # Mengaktifkan timeout sesi 10 menit
        session['is_admin'] = True
        return redirect(url_for('admin_dashboard'))

    err_msg = record_failed_login()
    flash(err_msg, 'error')
    return redirect(url_for('admin_page'))


@app.route('/admin-dashboard')
@login_required('admin')
def admin_dashboard():
    return render_template('dashboard_pelajaran.html', mapel_list=get_daftar_mapel(), role='admin')


@app.route('/admin-dashboard/mapel/<nama_mapel>')
@login_required('admin')
def admin_detail_mapel(nama_mapel):
    return render_template(
        'detail_pelajaran.html', 
        nama_mapel=nama_mapel, 
        grouped_files=get_grouped_files(nama_mapel), 
        role='admin',
        pengumuman=get_pengumuman(nama_mapel)
    )


@app.route('/admin/tambah-pengumuman/<nama_mapel>', methods=['POST'])
@login_required('admin')
def admin_tambah_pengumuman(nama_mapel):
    return process_tambah_pengumuman(nama_mapel, 'admin_detail_mapel')


@app.route('/admin/edit-pengumuman/<nama_mapel>/<int:index_pengumuman>', methods=['POST'])
@login_required('admin')
def admin_edit_pengumuman(nama_mapel, index_pengumuman):
    return process_edit_pengumuman(nama_mapel, index_pengumuman, 'admin_detail_mapel')


@app.route('/admin/hapus-pengumuman/<nama_mapel>/<int:index_pengumuman>', methods=['POST'])
@login_required('admin')
def admin_hapus_pengumuman(nama_mapel, index_pengumuman):
    return process_hapus_pengumuman(nama_mapel, index_pengumuman, 'admin_detail_mapel')


@app.route('/upload/mapel/<nama_mapel>', methods=['POST'])
@login_required('admin')
def upload_file_mapel(nama_mapel):
    return handle_upload(nama_mapel, 'Admin')


@app.route('/download/mapel/<nama_mapel>/<path:filename>')
@login_required('admin')
def download_file_mapel(nama_mapel, filename):
    increment_stat_safe(nama_mapel, filename, 'download')
    return send_from_directory(get_safe_path(nama_mapel), filename, as_attachment=True)


@app.route('/admin/view-player/<nama_mapel>')
@login_required('admin')
def admin_preview_file_mapel(nama_mapel):
    filename = request.args.get('filename')
    if not filename:
        return redirect(url_for('admin_detail_mapel', nama_mapel=nama_mapel))
    increment_stat_safe(nama_mapel, filename, 'preview')
    return render_template('preview_player.html', role='admin', nama_mapel=nama_mapel, filename=filename)


@app.route('/admin/delete/mapel/<nama_mapel>/<path:filename>', methods=['POST'])
@login_required('admin')
def admin_delete_file_mapel(nama_mapel, filename):
    handle_delete(nama_mapel, filename, 'Admin')
    return redirect(url_for('admin_detail_mapel', nama_mapel=nama_mapel))


@app.route('/admin/bulk-delete/mapel/<nama_mapel>', methods=['POST'])
@login_required('admin')
def admin_bulk_delete_file_mapel(nama_mapel):
    return handle_bulk_delete(nama_mapel, 'Admin')

# =========================================================================
# 👩‍🏫 MENU GURU
# =========================================================================

@app.route('/login-guru')
def guru_page():
    return render_template('login_guru.html')


@app.route('/login-guru-process', methods=['POST'])
def process_login_guru():
    allowed, lock_message = check_login_rate_limit()
    if not allowed:
        flash(lock_message, 'error_guru')
        return redirect(url_for('guru_page'))

    if check_password_hash(PASS_GURU_HASH, request.form.get('pass_guru', '')):
        reset_login_attempts()
        session.permanent = True  # Mengaktifkan timeout sesi 10 menit
        session['is_guru'] = True
        return redirect(url_for('guru_dashboard'))

    err_msg = record_failed_login()
    flash(err_msg, 'error_guru')
    return redirect(url_for('guru_page'))


@app.route('/guru-dashboard')
@login_required('guru')
def guru_dashboard():
    return render_template('dashboard_pelajaran.html', mapel_list=get_daftar_mapel(), role='guru')


@app.route('/guru-dashboard/mapel/<nama_mapel>')
@login_required('guru')
def guru_detail_mapel(nama_mapel):
    return render_template(
        'detail_pelajaran.html', 
        nama_mapel=nama_mapel, 
        grouped_files=get_grouped_files(nama_mapel), 
        role='guru', 
        status_izin=izin_upload_mapel.get(nama_mapel, False),
        pengumuman=get_pengumuman(nama_mapel)
    )


@app.route('/guru/toggle-izin/<nama_mapel>', methods=['POST'])
@login_required('guru')
def toggle_izin_upload(nama_mapel):
    izin_upload_mapel[nama_mapel] = not izin_upload_mapel.get(nama_mapel, False)
    status_teks = "DIIZINKAN" if izin_upload_mapel[nama_mapel] else "DITUTUP"
    flash(f'Akses siswa untuk {nama_mapel} sekarang {status_teks}!', 'success')
    return redirect(url_for('guru_detail_mapel', nama_mapel=nama_mapel))


@app.route('/guru/tambah-pengumuman/<nama_mapel>', methods=['POST'])
@login_required('guru')
def tambah_pengumuman(nama_mapel):
    return process_tambah_pengumuman(nama_mapel, 'guru_detail_mapel')


@app.route('/guru/edit-pengumuman/<nama_mapel>/<int:index_pengumuman>', methods=['POST'])
@login_required('guru')
def guru_edit_pengumuman(nama_mapel, index_pengumuman):
    return process_edit_pengumuman(nama_mapel, index_pengumuman, 'guru_detail_mapel')


@app.route('/guru/hapus-pengumuman/<nama_mapel>/<int:index_pengumuman>', methods=['POST'])
@login_required('guru')
def hapus_pengumuman(nama_mapel, index_pengumuman):
    return process_hapus_pengumuman(nama_mapel, index_pengumuman, 'guru_detail_mapel')


@app.route('/guru/upload/mapel/<nama_mapel>', methods=['POST'])
@login_required('guru')
def guru_upload_file_mapel(nama_mapel):
    return handle_upload(nama_mapel, 'Guru')


@app.route('/guru/download/mapel/<nama_mapel>/<path:filename>')
@login_required('guru')
def guru_download_file_mapel(nama_mapel, filename):
    increment_stat_safe(nama_mapel, filename, 'download')
    return send_from_directory(get_safe_path(nama_mapel), filename, as_attachment=True)


@app.route('/guru/view-player/<nama_mapel>')
@login_required('guru')
def guru_preview_file_mapel(nama_mapel):
    filename = request.args.get('filename')
    if not filename:
        return redirect(url_for('guru_detail_mapel', nama_mapel=nama_mapel))
    increment_stat_safe(nama_mapel, filename, 'preview')
    return render_template('preview_player.html', role='guru', nama_mapel=nama_mapel, filename=filename)


@app.route('/guru/delete/mapel/<nama_mapel>/<path:filename>', methods=['POST'])
@login_required('guru')
def guru_delete_file_mapel(nama_mapel, filename):
    handle_delete(nama_mapel, filename, 'Guru')
    return redirect(url_for('guru_detail_mapel', nama_mapel=nama_mapel))


@app.route('/guru/bulk-delete/mapel/<nama_mapel>', methods=['POST'])
@login_required('guru')
def guru_bulk_delete_file_mapel(nama_mapel):
    return handle_bulk_delete(nama_mapel, 'Guru')

# =========================================================================
# 🎓 MENU SISWA
# =========================================================================

@app.route('/siswa')
def siswa_page():
    return render_template('dashboard_pelajaran.html', mapel_list=get_daftar_mapel(), role='siswa')


@app.route('/siswa/mapel/<nama_mapel>')
def siswa_detail_mapel(nama_mapel):
    return render_template(
        'detail_pelajaran.html', 
        nama_mapel=nama_mapel, 
        grouped_files=get_grouped_files(nama_mapel), 
        role='siswa', 
        status_izin=izin_upload_mapel.get(nama_mapel, False),
        pengumuman=get_pengumuman(nama_mapel)
    )


@app.route('/siswa/upload/mapel/<nama_mapel>', methods=['POST'])
def siswa_upload_file_mapel(nama_mapel):
    if not izin_upload_mapel.get(nama_mapel, False):
        return jsonify({'status': 'error', 'message': 'Akses unggah file ditutup oleh Guru'}), 403
    return handle_upload(nama_mapel, 'Siswa')


@app.route('/siswa/download/mapel/<nama_mapel>/<path:filename>')
def siswa_download_file_mapel(nama_mapel, filename):
    increment_stat_safe(nama_mapel, filename, 'download')
    return send_from_directory(get_safe_path(nama_mapel), filename, as_attachment=True)


@app.route('/siswa/view-player/<nama_mapel>')
def siswa_preview_file_mapel(nama_mapel):
    filename = request.args.get('filename')
    if not filename:
        return redirect(url_for('siswa_detail_mapel', nama_mapel=nama_mapel))
    increment_stat_safe(nama_mapel, filename, 'preview')
    return render_template('preview_player.html', role='siswa', nama_mapel=nama_mapel, filename=filename)


@app.route('/siswa/delete/mapel/<nama_mapel>/<path:filename>', methods=['POST'])
def siswa_delete_file_mapel(nama_mapel, filename):
    flash('Siswa tidak memiliki akses untuk menghapus file!', 'error')
    return redirect(url_for('siswa_detail_mapel', nama_mapel=nama_mapel))


@app.route('/siswa/bulk-delete/mapel/<nama_mapel>', methods=['POST'])
def siswa_bulk_delete_file_mapel(nama_mapel):
    return jsonify({'status': 'error', 'message': 'Siswa tidak memiliki akses untuk menghapus file'}), 403


# =========================================================================
# 🚀 JALANKAN APLIKASI
# =========================================================================

if __name__ == '__main__':
    app.run(debug=False)