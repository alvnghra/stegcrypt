"""
utils.py - Modul Logika Inti StegCrypt
=======================================
Berisi fungsi-fungsi untuk:
1. Enkripsi & Dekripsi AES-256 (CBC mode dengan PBKDF2 key derivation)
2. Penyisipan & Ekstraksi pesan dengan LSB (Least Significant Bit) Steganography
"""

import os
import base64
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from PIL import Image

# ==================== KONSTANTA ====================
SALT_SIZE = 16          # 16 bytes salt untuk PBKDF2
IV_SIZE = 16            # 16 bytes IV untuk AES-CBC
KEY_SIZE = 32           # 32 bytes (256-bit) AES key
PBKDF2_ITERATIONS = 100000  # Iterasi PBKDF2 untuk memperkuat key derivation
DELIMITER = "###STEGCRYPT_END###"  # Penanda akhir pesan dalam stego-image


# ==================== FUNGSI KRIPTOGRAFI AES ====================

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Menurunkan kunci AES 256-bit dari password menggunakan PBKDF2-HMAC-SHA256.
    
    Args:
        password (str): Kunci rahasia dari pengguna.
        salt (bytes): Salt acak untuk mencegah rainbow table attack.
    
    Returns:
        bytes: Kunci AES 32-byte yang siap digunakan.
    """
    return PBKDF2(
        password.encode('utf-8'),
        salt,
        dkLen=KEY_SIZE,
        count=PBKDF2_ITERATIONS
    )


def encrypt_message(plaintext: str, password: str) -> str:
    """
    Mengenkripsi pesan menggunakan AES-256-CBC.
    
    Format output: base64(salt + iv + ciphertext)
    
    Args:
        plaintext (str): Pesan asli yang akan dienkripsi.
        password (str): Kunci rahasia.
    
    Returns:
        str: Ciphertext dalam format base64 string.
    """
    # Generate salt dan IV acak untuk setiap enkripsi (best practice)
    salt = get_random_bytes(SALT_SIZE)
    iv = get_random_bytes(IV_SIZE)
    
    # Derive key dari password
    key = derive_key(password, salt)
    
    # Inisialisasi cipher AES dengan mode CBC
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Padding plaintext (PKCS7) lalu enkripsi
    padded_data = pad(plaintext.encode('utf-8'), AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    
    # Gabungkan salt + iv + ciphertext, lalu encode base64
    encrypted_blob = salt + iv + ciphertext
    return base64.b64encode(encrypted_blob).decode('utf-8')


def decrypt_message(encrypted_b64: str, password: str) -> str:
    """
    Mendekripsi pesan yang dienkripsi dengan encrypt_message().
    
    Args:
        encrypted_b64 (str): Ciphertext base64 dari hasil enkripsi.
        password (str): Kunci rahasia yang sama dengan saat enkripsi.
    
    Returns:
        str: Plaintext asli.
    
    Raises:
        ValueError: Jika password salah atau data korup.
    """
    try:
        # Decode base64 untuk mendapatkan blob biner
        encrypted_blob = base64.b64decode(encrypted_b64)
        
        # Pisahkan komponen: salt | iv | ciphertext
        salt = encrypted_blob[:SALT_SIZE]
        iv = encrypted_blob[SALT_SIZE:SALT_SIZE + IV_SIZE]
        ciphertext = encrypted_blob[SALT_SIZE + IV_SIZE:]
        
        # Derive key yang sama dari password + salt
        key = derive_key(password, salt)
        
        # Dekripsi
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_plaintext = cipher.decrypt(ciphertext)
        plaintext = unpad(padded_plaintext, AES.block_size)
        
        return plaintext.decode('utf-8')
    except Exception as e:
        # Jika password salah, unpad akan gagal karena padding tidak valid
        raise ValueError("Kunci salah atau gambar tidak memiliki pesan") from e


# ==================== FUNGSI STEGANOGRAFI LSB ====================

def _text_to_bits(text: str) -> str:
    """
    Mengubah string menjadi representasi bit (binary string).
    Setiap karakter dikonversi ke 8-bit ASCII.
    """
    return ''.join(format(ord(c), '08b') for c in text)


def _bits_to_text(bits: str) -> str:
    """
    Mengubah binary string kembali menjadi text.
    Membaca per 8 bit dan mengkonversi ke karakter ASCII.
    """
    chars = []
    for i in range(0, len(bits), 8):
        byte = bits[i:i + 8]
        if len(byte) < 8:
            break
        chars.append(chr(int(byte, 2)))
    return ''.join(chars)


def hide_data_LSB(image_path: str, secret_data: str, output_path: str) -> None:
    """
    Menyembunyikan data text ke dalam piksel gambar PNG menggunakan metode LSB.
    
    Cara kerja:
    - Setiap karakter pesan = 8 bit
    - Setiap bit disisipkan pada Least Significant Bit dari channel R, G, B piksel
    - Sebuah delimiter ditambahkan di akhir pesan sebagai penanda berakhirnya data
    
    Args:
        image_path (str): Path gambar PNG asli.
        secret_data (str): Data yang akan disembunyikan (umumnya ciphertext).
        output_path (str): Path untuk menyimpan stego-image hasil.
    
    Raises:
        ValueError: Jika gambar terlalu kecil untuk menampung pesan.
    """
    # Buka gambar dan konversi ke RGB (memastikan 3 channel)
    img = Image.open(image_path).convert('RGB')
    width, height = img.size
    pixels = img.load()
    
    # Tambahkan delimiter agar saat ekstraksi tahu kapan berhenti
    data_to_hide = secret_data + DELIMITER
    binary_data = _text_to_bits(data_to_hide)
    data_length = len(binary_data)
    
    # Validasi kapasitas: 1 piksel menampung 3 bit (R, G, B)
    max_capacity = width * height * 3
    if data_length > max_capacity:
        raise ValueError(
            f"Gambar terlalu kecil untuk menampung pesan. "
            f"Kapasitas: {max_capacity // 8} karakter, "
            f"Dibutuhkan: {data_length // 8} karakter."
        )
    
    data_index = 0
    
    # Iterasi setiap piksel
    for y in range(height):
        for x in range(width):
            if data_index >= data_length:
                break
            
            r, g, b = pixels[x, y]
            
            # Modifikasi LSB channel R
            if data_index < data_length:
                r = (r & 0xFE) | int(binary_data[data_index])
                data_index += 1
            
            # Modifikasi LSB channel G
            if data_index < data_length:
                g = (g & 0xFE) | int(binary_data[data_index])
                data_index += 1
            
            # Modifikasi LSB channel B
            if data_index < data_length:
                b = (b & 0xFE) | int(binary_data[data_index])
                data_index += 1
            
            pixels[x, y] = (r, g, b)
        
        if data_index >= data_length:
            break
    
    # Simpan sebagai PNG (lossless) — penting agar LSB tidak hilang
    img.save(output_path, 'PNG')


def extract_data_LSB(image_path: str) -> str:
    """
    Mengekstrak data tersembunyi dari stego-image menggunakan metode LSB.
    
    Args:
        image_path (str): Path stego-image.
    
    Returns:
        str: Data yang berhasil diekstrak (sebelum delimiter).
    
    Raises:
        ValueError: Jika tidak ditemukan delimiter (gambar tidak berisi pesan).
    """
    img = Image.open(image_path).convert('RGB')
    width, height = img.size
    pixels = img.load()
    
    binary_data = []
    extracted_text = ""
    
    # Iterasi piksel dan kumpulkan LSB
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            binary_data.append(str(r & 1))
            binary_data.append(str(g & 1))
            binary_data.append(str(b & 1))
            
            # Cek delimiter setiap 8 bit (1 karakter)
            if len(binary_data) % 8 == 0:
                current_text = _bits_to_text(''.join(binary_data))
                if DELIMITER in current_text:
                    # Potong di posisi delimiter
                    extracted_text = current_text.split(DELIMITER)[0]
                    return extracted_text
    
    # Jika sampai akhir gambar tidak ada delimiter, berarti bukan stego-image
    raise ValueError("Kunci salah atau gambar tidak memiliki pesan")


# ==================== FUNGSI HELPER ====================

def is_valid_image(filename: str) -> bool:
    """
    Validasi ekstensi file harus .png atau .jpg/.jpeg
    """
    return filename.lower().endswith(('.png', '.jpg', '.jpeg'))


def is_valid_png(filename: str) -> bool:
    """Backward-compat alias."""
    return filename.lower().endswith('.png')
