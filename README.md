# 🔐 StegCrypt — AES + LSB Steganography

Aplikasi web untuk menyembunyikan pesan rahasia ke dalam gambar PNG menggunakan kombinasi **enkripsi AES-256** dan **steganografi LSB** (Least Significant Bit).

## 📁 Struktur Proyek

```
stegcrypt/
├── app.py                  # Flask main application
├── utils.py                # Modul AES + LSB
├── requirements.txt        # Daftar dependencies
├── templates/
│   └── index.html          # UI glassmorphism
├── uploads/                # Folder upload sementara (auto-dibuat)
└── outputs/                # Stego-image hasil (auto-dibuat)
```

## 🚀 Cara Menjalankan

### 1. Buat Virtual Environment (opsional tapi disarankan)

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Jalankan Aplikasi

```bash
python app.py
```

Buka browser: **http://127.0.0.1:5000**

## 🔧 Cara Pakai

### Encode (Sembunyikan Pesan)
1. Pilih tab **Encode**
2. Upload gambar PNG asli
3. Tulis pesan rahasia
4. Masukkan kunci/password
5. Klik **Enkripsi & Sisipkan** → unduh stego-image hasil

### Decode (Ekstrak Pesan)
1. Pilih tab **Decode**
2. Upload stego-image PNG
3. Masukkan kunci yang sama
4. Klik **Ekstrak & Dekripsi** → pesan asli ditampilkan

## 🛡️ Detail Teknis

- **Enkripsi**: AES-256-CBC dengan padding PKCS7
- **Key Derivation**: PBKDF2-HMAC-SHA256, 100.000 iterasi
- **Salt & IV**: 16 bytes acak, di-generate setiap enkripsi
- **Steganografi**: LSB pada channel R, G, B (3 bit per piksel)
- **Delimiter**: `###STEGCRYPT_END###` sebagai penanda akhir pesan
- **Format wajib**: PNG (lossless) agar LSB tidak rusak

## ⚠️ Catatan

- JPEG tidak didukung karena kompresi lossy akan merusak LSB
- Kapasitas pesan ≈ (lebar × tinggi × 3) / 8 byte
- Kunci yang salah akan menampilkan: *"Kunci salah atau gambar tidak memiliki pesan"*
