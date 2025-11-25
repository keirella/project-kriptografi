import streamlit as st
import sqlite3, os, io, base64, secrets
from datetime import datetime
import numpy as np
import pywt 
from PIL import Image
from Crypto.Cipher import Salsa20
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

st.set_page_config(page_title="Aplikasi Kriptografi", layout="centered")

DB_FILE = "app_kripto.db"

# ===== CSS Loader =====
def load_css(file, bg_path=None):
    try:
        with open(file, "r") as f:
            css = f.read()
        if bg_path:
            with open(bg_path, "rb") as img:
                bg_base64 = base64.b64encode(img.read()).decode()
            css = css.replace("BG_IMAGE", bg_base64)
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except:
        pass

load_css("style.css", "image/lucu.jpg")

# ===== Header =====
def render_header(title, with_icon=True):
    st.markdown(f"<h1 style='text-align:center;'>{title}</h1>", unsafe_allow_html=True)
    if with_icon:
        try:
            with open("image/icon.jpg", "rb") as f:
                encoded = base64.b64encode(f.read()).decode()
            st.markdown(
                f"""
                <div style="text-align:center; margin-bottom:20px;">
                    <img src="data:image/png;base64,{encoded}" 
                         width="200" 
                         style="border-radius:50%; margin-bottom:20px;">
                </div>
                """,
                unsafe_allow_html=True
            )
        except:
            pass

# ===== Crypto Helpers (tetap tersedia untuk mode teks/file) =====
def derive_key(password: str, salt: bytes, length=32):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=200000, backend=default_backend())
    return kdf.derive(password.encode())

def make_fernet(password: str, salt: bytes):
    key = derive_key(password, salt, length=32)
    return Fernet(base64.urlsafe_b64encode(key))

# Vigenere + Salsa20 (dipakai untuk mode teks, tidak untuk stego)
def vigenere_encrypt(text, key):
    key = key.lower(); out=[]; j=0
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[j % len(key)]) - ord('a')
            out.append(chr((ord(ch)-base+shift)%26 + base)); j+=1
        else: out.append(ch)
    return ''.join(out)

def vigenere_decrypt(cipher, key):
    key = key.lower(); out=[]; j=0
    for ch in cipher:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[j % len(key)]) - ord('a')
            out.append(chr((ord(ch)-base-shift)%26 + base)); j+=1
        else: out.append(ch)
    return ''.join(out)

def super_encrypt_text(plain, vkey, spass):
    v = vigenere_encrypt(plain, vkey)
    salt = b"salsa_salt_01"
    k = derive_key(spass, salt, 32)
    nonce = secrets.token_bytes(8)
    cipher = Salsa20.new(key=k, nonce=nonce)
    ct = cipher.encrypt(v.encode())
    return base64.b64encode(nonce+ct).decode()

def super_decrypt_text(b64, vkey, spass):
    data = base64.b64decode(b64)
    nonce, ct = data[:8], data[8:]
    k = derive_key(spass, b"salsa_salt_01", 32)
    cipher = Salsa20.new(key=k, nonce=nonce)
    pt = cipher.decrypt(ct).decode(errors="ignore")
    return vigenere_decrypt(pt, vkey)

# ===== LSB SPASIAL (PALING STABIL DENGAN FIX TYPE DATA) =====

def _str_to_bits(b: bytes):
    bits = []
    for byte in b:
        for i in range(8):
            bits.append((byte >> (7 - i)) & 1)
    return bits

def _bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte = (byte << 1) | bits[i + j]
            else:
                byte = (byte << 1)
        out.append(byte)
    return bytes(out)

def embed_lsb(cover_img: Image.Image, secret_data: bytes):
    # Konversi ke Grayscale (8-bit)
    img = np.array(cover_img.convert("RGB"), dtype=np.uint8)
    
    msg_len = len(secret_data)
    # Header: 4 byte (32 bit) untuk menyimpan panjang pesan
    data = msg_len.to_bytes(4, "big") + secret_data 

    bits = _str_to_bits(data)
    
    # Konversi ke int16 untuk menghindari masalah batasan uint8 saat operasi bitwise
    flat_img = img.astype(np.int16).flatten() 

    if len(bits) > len(flat_img):
        raise ValueError(f"Pesan terlalu besar untuk gambar ini. Kapasitas: {len(flat_img)//8 - 4} byte.")

    # Modifikasi LSB
    for i, bit in enumerate(bits):
        # Operasi bitwise pada int16
        flat_img[i] = (flat_img[i] & ~1) | bit 

    # Konversi kembali ke uint8
    stego = flat_img.reshape(img.shape).astype(np.uint8)
    return Image.fromarray(stego)


def extract_lsb(stego_img: Image.Image):
    # Konversi ke Grayscale (8-bit)
    img = np.array(stego_img.convert("RGB"), dtype=np.uint8)
    
    # Konversi ke int16 untuk menghindari masalah batasan uint8 saat operasi bitwise
    flat_img = img.astype(np.int16).flatten()

    # Ekstrak LSB
    bits = (flat_img & 1).tolist()
    
    if len(bits) < 32:
        raise ValueError("Header LSB tidak ditemukan: Gambar terlalu kecil.")

    # 1. Dekode Panjang Pesan (32 bit pertama)
    msg_len = 0
    for b in bits[:32]:
        msg_len = (msg_len << 1) | b

    total_bits = 32 + (msg_len * 8)
    
    # Penanganan error korupsi header (panjang pesan tidak valid)
    if total_bits > len(bits) or msg_len == 0:
        raise ValueError("Header LSB terkorupsi: Pesan tidak ditemukan atau panjang tidak valid.")

    # 2. Ekstrak Data Pesan
    data_bits = bits[32:total_bits]
    
    return _bits_to_bytes(data_bits)

# ===== AES File =====
def encrypt_file_aes256(data: bytes, password: str):
    salt = secrets.token_bytes(16)
    key = derive_key(password, salt, 32)
    aes = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aes.encrypt(nonce, data, None)
    return salt + nonce + ct

def decrypt_file_aes256(packed: bytes, password: str):
    salt = packed[:16]; nonce = packed[16:28]; ct = packed[28:]
    key = derive_key(password, salt, 32)
    return AESGCM(key).decrypt(nonce, ct, None)

# ===== Database =====
def init_db():
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
                 id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt BLOB, pwd_hash BLOB)''')
    c.execute('''CREATE TABLE IF NOT EXISTS history (
                 id INTEGER PRIMARY KEY, username TEXT, kind TEXT, filename TEXT, algorithm TEXT, data BLOB, created TEXT)''')
    conn.commit(); conn.close()

def add_user(username, pwd_hash, salt):
    conn = sqlite3.connect(DB_FILE)
    conn.execute("INSERT INTO users (username, salt, pwd_hash) VALUES (?,?,?)", (username, salt, pwd_hash))
    conn.commit(); conn.close()

def get_user(username):
    c=sqlite3.connect(DB_FILE); cur=c.cursor()
    cur.execute("SELECT id,username,salt,pwd_hash FROM users WHERE username=?", (username,))
    r = cur.fetchone(); c.close(); return r

def save_history(username, kind, filename, alg, data_bytes):
    conn = sqlite3.connect(DB_FILE)
    conn.execute("INSERT INTO history (username,kind,filename,algorithm,data,created) VALUES (?,?,?,?,?,?)",
                 (username, kind, filename, alg, data_bytes, datetime.utcnow().isoformat()))
    conn.commit(); conn.close()

def fetch_history(username):
    c=sqlite3.connect(DB_FILE); cur=c.cursor()
    cur.execute("SELECT id,kind,filename,algorithm,created FROM history WHERE username=? ORDER BY id DESC", (username,))
    rows = cur.fetchall(); c.close(); return rows

def fetch_history_blob(row_id):
    c=sqlite3.connect(DB_FILE); cur=c.cursor()
    cur.execute("SELECT data FROM history WHERE id=?", (row_id,))
    r = cur.fetchone(); c.close()
    return r[0] if r else None

# ===== Streamlit Pages =====
init_db()
if "user" not in st.session_state: st.session_state.user = None
if "pw" not in st.session_state: st.session_state.pw = None
if "page" not in st.session_state: st.session_state.page = "welcome"

def show_welcome_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("🔒 Aplikasi Enkripsi & Dekripsi", with_icon=True)
    st.markdown('<div style="text-align:center;">', unsafe_allow_html=True)
    if st.button("Mulai Sekarang"):
        st.session_state.page = "login"
        st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

def login_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("Login", with_icon=True)
    u = st.text_input("Username")
    p = st.text_input("Password", type="password")
    if st.button("Login"):
        row = get_user(u)
        if not row:
            st.error("User tidak ditemukan")
        else:
            _,_,salt,stored_hash = row
            test = derive_key(p, salt, 32)
            if secrets.compare_digest(test, stored_hash):
                st.session_state.user = u
                st.session_state.pw = p
                st.session_state.page = "menu"
                st.rerun()
            else:
                st.error("Password salah")
    if st.button("Belum punya akun? Daftar"):
        st.session_state.page = "signup"
        st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

def signup_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("Buat Akun", with_icon=True)
    su = st.text_input("Username baru")
    sp = st.text_input("Password", type="password")
    if st.button("Sign Up"):
        if get_user(su):
            st.error("User sudah ada")
        else:
            salt = secrets.token_bytes(16)
            pwd_hash = derive_key(sp, salt, 32)
            add_user(su, pwd_hash, salt)
            st.success("Pendaftaran berhasil! Silakan login.")
    if st.button("Sudah punya akun? Login"):
        st.session_state.page = "login"
        st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

def menu_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header(f"Halo, {st.session_state.user}", with_icon=True)
    if st.button("🔐 Enkripsi"): st.session_state.page = "enc_main"; st.rerun()
    if st.button("🔓 Dekripsi"): st.session_state.page = "dec_main"; st.rerun()
    if st.button("🕒 Histori"): st.session_state.page = "history"; st.rerun()
    if st.button("🚪 Logout"):
        st.session_state.user = None; st.session_state.pw = None; st.session_state.page = "login"; st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

def enc_main_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("Enkripsi Data", with_icon=False)

    kind = st.selectbox("Pilih jenis data", ["Teks", "File", "Gambar"])
    user_row = get_user(st.session_state.user)
    _, username, salt, _ = user_row
    fernet = make_fernet(st.session_state.pw, salt)

    if kind == "Teks":
        text = st.text_area("Masukkan teks")
        vkey = st.text_input("Kunci Vigenere")
        spass = st.text_input("Kunci Salsa")
        if st.button("Enkrip"):
            try:
                cipher = super_encrypt_text(text, vkey, spass)
                blob = fernet.encrypt(cipher.encode())
                save_history(username, "teks", "message.txt", "vigenere+salsa20", blob)
                st.success("Tersimpan. Hasil:")
                st.code(cipher)
            except Exception as e:
                st.error(f"Gagal enkripsi: {e}")

    elif kind == "File":
        up = st.file_uploader("Pilih file")
        fpwd = st.text_input("Password file")
        if up and st.button("Enkrip File"):
            try:
                packed = encrypt_file_aes256(up.read(), fpwd)
                blob = fernet.encrypt(packed)
                save_history(username, "file", up.name, "aes256gcm", blob)
                st.download_button("Download File Terenkripsi", packed, file_name=up.name + ".enc")
                st.success("File berhasil terenkripsi")
            except Exception as e:
                st.error(f"Gagal enkripsi file: {e}")

    elif kind == "Gambar":
        up = st.file_uploader("Pilih gambar (sebaiknya PNG)", type=["png","jpg","jpeg"])
        secret = st.text_input("Pesan yang ingin disisipkan")
        if up:
            try:
                img = Image.open(up)
            except Exception as e:
                st.error("Gagal membuka gambar: " + str(e))
                img = None

            if img:
                # Perkiraan kapasitas LSB Spasial (1 bit per piksel grayscale)
                H, W = img.size
                capacity_bits = H * W * 3
                max_bytes_est = capacity_bits // 8 - 4

                st.info(f"Kapasitas gambar: ~{max_bytes_est} byte teks. (Menggunakan LSB SPASIAL)")
                if secret and st.button("Sisipkan", key="sisip_gambar"):
                    try:
                        payload = secret.encode("utf-8")
                        if len(payload) > max_bytes_est:
                            st.error(f"Pesan terlalu panjang. Maksimum ~{max_bytes_est} byte untuk gambar ini.")
                        else:
                            stego = embed_lsb(img, payload) # Panggil fungsi LSB Spasial yang sudah diperbaiki
                            buf = io.BytesIO()
                            stego.save(buf, format="PNG")
                            data = buf.getvalue()
                            blob = fernet.encrypt(data)
                            save_history(username, "gambar", up.name, "lsb_spatial", blob) # Simpan dengan algoritma "lsb_spatial"
                            st.image(Image.open(io.BytesIO(data)), width=700)
                            st.download_button("Download Stego PNG", data, file_name="stego_lsb.png")
                            st.success("Pesan berhasil disisipkan ke dalam gambar!")
                    except Exception as e:
                        st.error(f"Gagal menyisipkan pesan: {e}")

    if st.button("⬅ Kembali"):
        st.session_state.page = "menu"
        st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)

def dec_main_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("Dekripsi Data", with_icon=False)
    kind = st.selectbox("Pilih jenis data", ["Teks", "File", "Gambar"])

    if kind == "Teks":
        cipher = st.text_area("Masukkan cipher (base64)")
        vkey = st.text_input("Kunci Vigenere")
        spass = st.text_input("Kunci Salsa")
        if st.button("Dekripsi"):
            try:
                out = super_decrypt_text(cipher, vkey, spass)
                st.success("Hasil Dekripsi:")
                st.code(out)
            except Exception as e:
                st.error(f"Gagal dekripsi teks: {e}")

    elif kind == "File":
        up = st.file_uploader("File terenkripsi (.enc)")
        fpwd = st.text_input("Password file")
        if up and st.button("Dekripsi File"):
            try:
                out = decrypt_file_aes256(up.read(), fpwd)
                st.download_button("Download File Asli", out, file_name="decrypted_file")
                st.success("File berhasil didekripsi")
            except Exception as e:
                st.error("Password salah atau file rusak")

    elif kind == "Gambar":
        up = st.file_uploader("Gambar stego", type=["png","jpg","jpeg"])
        if up:
            try:
                im = Image.open(up)
            except:
                st.error("Gagal membuka gambar")
                im = None
            if im:
                if st.button("Ekstrak Pesan", key="extr_gambar"):
                    try:
                        raw = extract_lsb(im) # Panggil fungsi LSB Spasial yang sudah diperbaiki
                        try:
                            text = raw.decode("utf-8")
                        except:
                            text = raw.decode("latin-1", errors="ignore")
                        st.success("Pesan tersembunyi:")
                        st.text_area("Hasil ekstraksi", text, height=150)
                    except ValueError as ve:
                         st.error(f"Gagal ekstrak pesan (Header LSB Error): {ve}. Harap gunakan gambar stego yang dibuat dengan algoritma LSB Spasial.")
                    except Exception as e:
                        st.error(f"Gagal ekstrak pesan: Terjadi kesalahan umum ({e})")

    if st.button("⬅ Kembali"):
        st.session_state.page = "menu"
        st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)

def history_card():
    st.markdown('<div class="card-flag">', unsafe_allow_html=True)
    render_header("Histori", with_icon=False)
    user_row = get_user(st.session_state.user)
    _,username,salt,_ = user_row
    fernet = make_fernet(st.session_state.pw, salt)
    rows = fetch_history(username)
    if not rows:
        st.info("Belum ada histori.")
    for rid, kind, fname, alg, created in rows:
        st.write(f"📄 {kind} | {fname} | {alg}")
        st.caption(created)
        if st.button("Tampilkan", key=f"show_{rid}"):
            blob = fetch_history_blob(rid)
            try:
                data = fernet.decrypt(blob)
                if kind == "teks":
                    st.code(data.decode())
                elif kind == "file":
                    st.download_button("Download File", data, file_name=fname.replace('.enc',''))
                elif kind == "gambar":
                    st.image(Image.open(io.BytesIO(data)), width=700)

            except:
                st.error("Gagal dekripsi histori.")
    if st.button("⬅ Kembali"): st.session_state.page="menu"; st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

# routing
if st.session_state.page == "welcome":
    show_welcome_card()
elif st.session_state.page == "login":
    login_card()
elif st.session_state.page == "signup":
    signup_card()
elif st.session_state.page == "menu":
    menu_card()
elif st.session_state.page == "enc_main":
    enc_main_card()
elif st.session_state.page == "dec_main":
    dec_main_card()
elif st.session_state.page == "history":
    history_card()