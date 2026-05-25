"""
app.py - Aplikasi Web Flask StegCrypt
Support: PNG dan JPG/JPEG input untuk encode
Output encode selalu PNG (lossless agar LSB terjaga)
"""

import os
import uuid
from flask import Flask, render_template, request, send_from_directory, jsonify, url_for
from werkzeug.utils import secure_filename
from utils import encrypt_message, decrypt_message, hide_data_LSB, extract_data_LSB, is_valid_image, is_valid_png

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
OUTPUT_FOLDER = os.path.join(BASE_DIR, 'outputs')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(OUTPUT_FOLDER, exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['OUTPUT_FOLDER'] = OUTPUT_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/encode', methods=['POST'])
def encode():
    try:
        if 'image' not in request.files:
            return jsonify({'success': False, 'message': 'Tidak ada file gambar yang diunggah.'}), 400

        file = request.files['image']
        message = request.form.get('message', '').strip()
        secret_key = request.form.get('secret_key', '').strip()

        if file.filename == '':
            return jsonify({'success': False, 'message': 'Silakan pilih file gambar.'}), 400
        if not message:
            return jsonify({'success': False, 'message': 'Pesan rahasia tidak boleh kosong.'}), 400
        if not secret_key:
            return jsonify({'success': False, 'message': 'Kunci rahasia tidak boleh kosong.'}), 400
        if not is_valid_image(file.filename):
            return jsonify({'success': False, 'message': 'Format tidak didukung. Gunakan PNG atau JPG/JPEG.'}), 400

        unique_id = uuid.uuid4().hex[:8]
        filename = secure_filename(file.filename)
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{unique_id}_{filename}")
        file.save(input_path)

        output_filename = f"stego_{unique_id}.png"
        output_path = os.path.join(app.config['OUTPUT_FOLDER'], output_filename)
        is_jpg = file.filename.lower().endswith(('.jpg', '.jpeg'))

        ciphertext = encrypt_message(message, secret_key)
        hide_data_LSB(input_path, ciphertext, output_path)

        try:
            os.remove(input_path)
        except OSError:
            pass

        note = " (JPG dikonversi ke PNG agar LSB akurat)" if is_jpg else ""
        return jsonify({
            'success': True,
            'message': f'Pesan berhasil dienkripsi dan disisipkan{note}!',
            'download_url': url_for('download_file', filename=output_filename),
            'filename': output_filename
        })

    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': f'Terjadi kesalahan: {str(e)}'}), 500


@app.route('/decode', methods=['POST'])
def decode():
    try:
        if 'image' not in request.files:
            return jsonify({'success': False, 'message': 'Tidak ada file gambar yang diunggah.'}), 400

        file = request.files['image']
        secret_key = request.form.get('secret_key', '').strip()

        if file.filename == '':
            return jsonify({'success': False, 'message': 'Silakan pilih file stego-image.'}), 400
        if not secret_key:
            return jsonify({'success': False, 'message': 'Kunci rahasia tidak boleh kosong.'}), 400
        if not is_valid_png(file.filename):
            return jsonify({'success': False, 'message': 'Stego-image harus berformat PNG. File hasil encode selalu PNG.'}), 400

        unique_id = uuid.uuid4().hex[:8]
        filename = secure_filename(file.filename)
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"decode_{unique_id}_{filename}")
        file.save(input_path)

        try:
            extracted = extract_data_LSB(input_path)
            plaintext = decrypt_message(extracted, secret_key)
            return jsonify({'success': True, 'message': 'Pesan berhasil diekstrak dan didekripsi!', 'plaintext': plaintext})
        finally:
            try:
                os.remove(input_path)
            except OSError:
                pass

    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400
    except Exception:
        return jsonify({'success': False, 'message': 'Kunci salah atau gambar tidak memiliki pesan.'}), 400


@app.route('/download/<filename>')
def download_file(filename):
    return send_from_directory(app.config['OUTPUT_FOLDER'], secure_filename(filename), as_attachment=True)


@app.errorhandler(413)
def too_large(e):
    return jsonify({'success': False, 'message': 'File terlalu besar. Maksimal 16 MB.'}), 413


if __name__ == '__main__':
    print("=" * 60)
    print("  StegCrypt - AES + LSB Steganography")
    print("  Server berjalan di: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=5000)
