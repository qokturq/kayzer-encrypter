import sys
import os
import struct
import re
import ctypes  # EKLENDİ: Başlık çubuğu rengine müdahale etmek için
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QPushButton, QLabel,
                             QFileDialog, QMessageBox, QDialog, QLineEdit, QProgressBar,
                             QCheckBox, QHBoxLayout, QFrame, QGraphicsDropShadowEffect, QLayout)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QByteArray
from PyQt5.QtGui import QIcon, QColor, QFont
from PyQt5.QtSvg import QSvgWidget

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import argon2

APP_NAME = "Kayzer Encrypter"
DEVELOPER_CREDIT = "© 2026 Developed by Göktürk Vural"

# SVG klasör ikonu (tema mavisiyle uyumlu, outline stil)
FOLDER_ICON_SVG = """
<svg width="52" height="52" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
    <path d="M3 6.5C3 5.67157 3.67157 5 4.5 5H9.17157C9.5694 5 9.95093 5.15804 10.2322 5.43934L11.5 6.70711C11.7812 6.98841 12.1628 7.14645 12.5607 7.14645H19.5C20.3284 7.14645 21 7.81802 21 8.64645V17.5C21 18.3284 20.3284 19 19.5 19H4.5C3.67157 19 3 18.3284 3 17.5V6.5Z"
          fill="#16324A" stroke="#4FA3E3" stroke-width="1.2" stroke-linejoin="round"/>
</svg>
"""

# --- MERKEZİ QSS (STİL) DOSYASI - LACİVERT / GÜVEN TEMASI ---
GLOBAL_STYLES = """
    QWidget {
        background-color: #0B1420;
        color: #E4EBF3;
        font-family: 'Segoe UI', Arial;
    }
    QLabel {
        color: #E4EBF3;
        background-color: transparent;
    }
    QLineEdit {
        font-size: 14px;
        padding: 10px;
        border: 1px solid #22344A;
        border-radius: 6px;
        background-color: #101C2B;
        color: #E4EBF3;
        selection-background-color: #2F80ED;
    }
    QLineEdit:focus {
        border: 1px solid #2F80ED;
        background-color: #13223434;
    }
    QPushButton {
        background-color: #1F6FEB;
        color: white;
        font-size: 14px;
        font-weight: 600;
        padding: 11px;
        border: none;
        border-radius: 6px;
    }
    QPushButton:hover {
        background-color: #3782F0;
    }
    QPushButton:pressed {
        background-color: #1856BC;
    }
    QPushButton#btn_cancel, QPushButton#btn_select {
        background-color: #101C2B;
        border: 1px solid #22344A;
        color: #C3D2E3;
    }
    QPushButton#btn_cancel:hover, QPushButton#btn_select:hover {
        background-color: #16283B;
    }
    QPushButton#btn_cancel:disabled {
        background-color: #0E1826;
        color: #556A80;
    }
    QPushButton#btn_accent {
        background-color: #2DA3E0;
        color: #06121F;
    }
    QPushButton#btn_accent:hover {
        background-color: #45B4EE;
    }
    QPushButton#btn_accent:pressed {
        background-color: #2389C2;
    }
    QProgressBar {
        border: 1px solid #22344A;
        border-radius: 6px;
        background-color: #101C2B;
        text-align: center;
        color: white;
    }
    QProgressBar::chunk {
        background-color: #2F80ED;
        border-radius: 5px;
    }
    QCheckBox {
        font-size: 13px;
        background-color: transparent;
    }
    QCheckBox::indicator {
        width: 18px;
        height: 18px;
        border: 1px solid #22344A;
        border-radius: 4px;
        background-color: #101C2B;
    }
    QCheckBox::indicator:checked {
        background-color: #2F80ED;
        border: 1px solid #2F80ED;
    }
    QFrame#card {
        background-color: #0F1C2C;
        border: 1px solid #1D2E42;
        border-radius: 12px;
    }
    QFrame#divider {
        background-color: #1D2E42;
        max-height: 1px;
        min-height: 1px;
    }
"""


def get_safe_icon(icon_name):
    """İkon dosyası yoksa programın çökmesini engeller."""
    if os.path.exists(icon_name):
        return QIcon(icon_name)
    return QIcon()


def generate_key(password, salt):
    """Argon2id KDF kullanarak paroladan 32 byte'lık (AES-256) güçlü anahtar üretir."""
    return argon2.low_level.hash_secret_raw(
        secret=password.encode('utf-8'),
        salt=salt,
        time_cost=3,
        memory_cost=131072,  # 128 MB RAM kullanımı
        parallelism=4,
        hash_len=32,
        type=argon2.low_level.Type.ID
    )


def read_gokt_header(filepath):
    """GOKT header'ını okur ve (salt, nonce, ext_str, header_size) döndürür."""
    try:
        with open(filepath, 'rb') as f:
            magic = f.read(4)
            if magic != b'GOKT':
                return None
            salt = f.read(16)
            nonce = f.read(12)
            ext_len_data = f.read(2)
            if not ext_len_data:
                return None
            ext_len = struct.unpack('<H', ext_len_data)[0]
            ext = f.read(ext_len).decode('utf-8')
            header_size = 4 + 16 + 12 + 2 + ext_len
            return salt, nonce, ext, header_size
    except Exception:
        return None


class CryptoWorker(QThread):
    progress = pyqtSignal(int)
    status = pyqtSignal(str)
    finished = pyqtSignal(bool, str)

    def __init__(self, action, file_path, save_path, password, delete_original):
        super().__init__()
        self.action = action
        self.file_path = file_path
        self.save_path = save_path
        self.password = password
        self.delete_original = delete_original
        self.chunk_size = 64 * 1024  # 64 KB okuma/yazma blokları (RAM dostu)

    def run(self):
        try:
            file_size = os.path.getsize(self.file_path)

            if self.action == 'encrypt':
                self.status.emit("Güvenlik anahtarı türetiliyor (Argon2id)...")
                salt = get_random_bytes(16)
                key = generate_key(self.password, salt)

                self.status.emit("Dosya şifreleniyor...")
                nonce = get_random_bytes(12)  # GCM için standart 96-bit nonce
                cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

                ext = os.path.splitext(self.file_path)[1].encode('utf-8')

                tmp_out = self.save_path + ".kztmp"
                with open(self.file_path, 'rb') as f_in, open(tmp_out, 'wb') as f_out:
                    f_out.write(b'GOKT')
                    f_out.write(salt)
                    f_out.write(cipher.nonce)
                    f_out.write(struct.pack('<H', len(ext)))
                    f_out.write(ext)

                    processed = 0
                    while True:
                        if self.isInterruptionRequested():
                            raise InterruptedError("İşlem kullanıcı tarafından iptal edildi.")

                        chunk = f_in.read(self.chunk_size)
                        if not chunk:
                            break
                        encrypted_chunk = cipher.encrypt(chunk)
                        f_out.write(encrypted_chunk)

                        processed += len(chunk)
                        if file_size > 0:
                            self.progress.emit(int((processed / file_size) * 100))

                    tag = cipher.digest()
                    f_out.write(tag)

                os.replace(tmp_out, self.save_path)

                if self.delete_original:
                    self.status.emit("Orijinal dosya siliniyor...")
                    os.remove(self.file_path)

                self.finished.emit(True, f'Şifreleme tamamlandı!\nKaydedildi: {os.path.basename(self.save_path)}')

            elif self.action == 'decrypt':
                header = read_gokt_header(self.file_path)
                if not header:
                    self.finished.emit(False, "Geçersiz veya desteklenmeyen şifreli dosya formatı!")
                    return

                salt, nonce, ext, header_size = header
                ciphertext_size = file_size - header_size - 16  # -16 is for MAC tag

                if ciphertext_size < 0:
                    self.finished.emit(False, "Dosya bozuk veya eksik!")
                    return

                self.status.emit("Güvenlik anahtarı türetiliyor (Argon2id)...")
                key = generate_key(self.password, salt)

                self.status.emit("Dosya çözülüyor...")
                cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

                # Doğrulama tamamlanana kadar geçici dosyaya yaz; MAC doğrulanmadan
                # asıl hedef dosya asla oluşturulmaz/açığa çıkmaz.
                tmp_out = self.save_path + ".kztmp"
                with open(self.file_path, 'rb') as f_in:
                    f_in.seek(header_size)  # Header'ı atla

                    with open(tmp_out, 'wb') as f_out:
                        processed = 0
                        while processed < ciphertext_size:
                            if self.isInterruptionRequested():
                                raise InterruptedError("İşlem kullanıcı tarafından iptal edildi.")

                            to_read = min(self.chunk_size, ciphertext_size - processed)
                            chunk = f_in.read(to_read)
                            decrypted_chunk = cipher.decrypt(chunk)
                            f_out.write(decrypted_chunk)

                            processed += len(chunk)
                            if ciphertext_size > 0:
                                self.progress.emit(int((processed / ciphertext_size) * 100))

                        tag = f_in.read(16)

                    self.status.emit("Bütünlük doğrulanıyor (MAC)...")
                    try:
                        cipher.verify(tag)
                    except ValueError:
                        os.remove(tmp_out)
                        self.finished.emit(False, "MAC doğrulaması başarısız! (Şifre yanlış veya dosya bütünlüğü bozulmuş)")
                        return

                # Doğrulama başarılı: yalnızca şimdi asıl dosyaya atomik olarak taşı
                os.replace(tmp_out, self.save_path)

                if self.delete_original:
                    self.status.emit("Orijinal dosya siliniyor...")
                    os.remove(self.file_path)

                self.finished.emit(True, f'Çözme tamamlandı!\nKaydedildi: {os.path.basename(self.save_path)}')

        except InterruptedError as e:
            for p in (self.save_path, self.save_path + ".kztmp"):
                if os.path.exists(p):
                    try:
                        os.remove(p)  # Yarım kalan çöp dosyayı sil
                    except OSError:
                        pass
            self.finished.emit(False, str(e))
        except PermissionError:
            self.finished.emit(False, "Erişim reddedildi! Dosya başka bir programda açık olabilir veya yazma/okuma izniniz yok.")
        except OSError as e:
            self.finished.emit(False, f"Disk veya dosya sistemi hatası: {str(e)}")
        except Exception as e:
            self.finished.emit(False, f'Beklenmeyen kritik hata: {str(e)}')


class PasswordDialog(QDialog):
    def __init__(self, title, prompt, mode='decrypt', parent=None):
        super().__init__(parent)
        self.mode = mode
        self.setWindowTitle(title)
        self.setFixedSize(380, 300 if mode == 'encrypt' else 210)

        # --- EKLENDİ: Dialog Title Bar'ını Koyu Gri Yapma (Windows) ---
        if sys.platform == "win32":
            try:
                hwnd = int(self.winId())
                caption_color = ctypes.c_int(0x00333333) # 0x00bbggrr formatında Koyu Gri
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
                dark_mode = ctypes.c_int(1)
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_mode), ctypes.sizeof(dark_mode))
            except Exception:
                pass
        # --------------------------------------------------------------

        layout = QVBoxLayout()
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        self.label = QLabel(prompt)
        layout.addWidget(self.label)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Şifre")
        self.password_input.textChanged.connect(self.update_password_strength)
        layout.addWidget(self.password_input)

        if self.mode == 'encrypt':
            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.Password)
            self.confirm_input.setPlaceholderText("Şifreyi tekrar girin")
            layout.addWidget(self.confirm_input)

            self.info_label = QLabel("Kurallar: Min 12 karakter, Büyük, Küçük, Rakam, Sembol")
            self.info_label.setStyleSheet("font-size: 11px; color: #6C88A8;")
            layout.addWidget(self.info_label)

            self.strength_bar = QProgressBar()
            self.strength_bar.setValue(0)
            self.strength_bar.setMaximum(100)
            self.strength_bar.setTextVisible(False)
            self.strength_bar.setFixedHeight(8)
            layout.addWidget(self.strength_bar)

        button_layout = QHBoxLayout()
        self.cancel_btn = QPushButton("İptal")
        self.cancel_btn.setObjectName("btn_cancel")
        self.cancel_btn.setIcon(get_safe_icon("cancel.png"))
        self.cancel_btn.clicked.connect(self.reject)
        button_layout.addWidget(self.cancel_btn)

        self.ok_btn = QPushButton("Onayla")
        self.ok_btn.setObjectName("btn_accent")
        self.ok_btn.setIcon(get_safe_icon("lock.png") if mode == 'encrypt' else get_safe_icon("unlock.png"))
        self.ok_btn.clicked.connect(self.accept)
        button_layout.addWidget(self.ok_btn)

        layout.addLayout(button_layout)
        self.setLayout(layout)

    def check_password_strength(self, password):
        """Katı şifre kuralları: Min 12 char, Büyük, Küçük, Rakam, Sembol"""
        if len(password) < 12:
            return False, "En az 12 karakter olmalı"
        if not re.search(r"[A-Z]", password):
            return False, "Büyük harf içermeli"
        if not re.search(r"[a-z]", password):
            return False, "Küçük harf içermeli"
        if not re.search(r"\d", password):
            return False, "Rakam içermeli"
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            return False, "Sembol içermeli"
        return True, "Güçlü"

    def update_password_strength(self):
        if self.mode != 'encrypt':
            return

        password = self.password_input.text()
        score = 0
        if len(password) >= 12:
            score += 20
        if re.search(r"[A-Z]", password):
            score += 20
        if re.search(r"[a-z]", password):
            score += 20
        if re.search(r"\d", password):
            score += 20
        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            score += 20

        self.strength_bar.setValue(score)

        if score < 60:
            color = "#D1697A"  # Kırmızımsı
        elif score < 100:
            color = "#D9B75F"  # Altın-sarı
        else:
            color = "#5FBE8A"  # Yeşil

        self.strength_bar.setStyleSheet(f"QProgressBar::chunk {{ background-color: {color}; border-radius: 5px; }}")

    def get_password(self):
        return self.password_input.text()

    def accept(self):
        if self.mode == 'decrypt':
            if not self.password_input.text():
                QMessageBox.warning(self, "Hata", "Lütfen şifreyi girin!")
                return

        if self.mode == 'encrypt':
            if self.password_input.text() != self.confirm_input.text():
                QMessageBox.warning(self, "Hata", "Şifreler eşleşmiyor!")
                return

            is_strong, msg = self.check_password_strength(self.password_input.text())
            if not is_strong:
                QMessageBox.warning(self, "Zayıf Şifre", f"Şifre politikası ihlali:\n- {msg}")
                return

        super().accept()


class EncryptDecryptApp(QWidget):
    def __init__(self):
        super().__init__()
        self.selected_file = None
        self.worker = None
        self.initUI()

    def initUI(self):
        self.setWindowTitle(f'{APP_NAME} v1.4')
        self.setAcceptDrops(True)

        # --- EKLENDİ: Ana Pencere Title Bar'ını Koyu Gri Yapma (Windows) ---
        if sys.platform == "win32":
            try:
                hwnd = int(self.winId())
                caption_color = ctypes.c_int(0x00333333) # 0x00bbggrr formatında Koyu Gri
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
                dark_mode = ctypes.c_int(1)
                ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_mode), ctypes.sizeof(dark_mode))
            except Exception:
                pass
        # -------------------------------------------------------------------

        outer_layout = QVBoxLayout()
        outer_layout.setContentsMargins(28, 26, 28, 22)
        outer_layout.setSpacing(18)

        # --- Başlık bloğu ---
        title_label = QLabel(APP_NAME.upper())
        title_label.setStyleSheet(
            "font-size: 30px; font-weight: 800; color: #EAF2FB; letter-spacing: 3px; background: transparent;"
        )
        title_label.setAlignment(Qt.AlignCenter)
        outer_layout.addWidget(title_label)

        subtitle_label = QLabel("AES-256 GCM  •  Argon2id  •  Askeri düzey şifreleme")
        subtitle_label.setStyleSheet("font-size: 12px; color: #6C88A8; letter-spacing: 1px; background: transparent;")
        subtitle_label.setAlignment(Qt.AlignCenter)
        outer_layout.addWidget(subtitle_label)

        top_divider = QFrame()
        top_divider.setObjectName("divider")
        outer_layout.addWidget(top_divider)

        # --- Kart (dosya seçimi) ---
        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout()
        card_layout.setContentsMargins(28, 26, 28, 26)
        card_layout.setSpacing(16)

        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(32)
        shadow.setColor(QColor(0, 0, 0, 150))
        shadow.setOffset(0, 6)
        card.setGraphicsEffect(shadow)

        # SVG klasör ikonu, dosya durumu yazısının hemen üstünde ortalı,
        # kartla aynı (şeffaf) zeminde - ayrı bir kutu görünümü yok
        icon_row = QHBoxLayout()
        self.folder_icon = QSvgWidget()
        self.folder_icon.load(QByteArray(FOLDER_ICON_SVG.encode('utf-8')))
        self.folder_icon.setFixedSize(76, 76)
        self.folder_icon.setStyleSheet("background: transparent;")
        self.folder_icon.setAttribute(Qt.WA_TranslucentBackground, True)
        icon_row.addStretch()
        icon_row.addWidget(self.folder_icon)
        icon_row.addStretch()
        card_layout.addLayout(icon_row)

        self.file_label = QLabel('Seçilen Dosya: Yok\n(Dosyayı buraya sürükleyebilirsiniz)')
        self.file_label.setAlignment(Qt.AlignCenter)
        self.file_label.setStyleSheet("font-size: 14px; color: #9FB6CE; background: transparent;")
        card_layout.addWidget(self.file_label)

        select_file_btn = QPushButton('Dosya Seç')
        select_file_btn.setObjectName("btn_select")
        select_file_btn.setIcon(get_safe_icon("folder.png"))
        select_file_btn.setMinimumHeight(40)
        select_file_btn.clicked.connect(self.select_file)
        card_layout.addWidget(select_file_btn)

        self.delete_checkbox = QCheckBox("İşlem sonrası orijinal dosyayı sil (Kalıcı)")
        self.delete_checkbox.setStyleSheet("color: #E08A97; background: transparent;")
        card_layout.addWidget(self.delete_checkbox)

        buttons_layout = QHBoxLayout()
        buttons_layout.setSpacing(12)

        encrypt_btn = QPushButton('Şifrele')
        encrypt_btn.setObjectName("btn_accent")
        encrypt_btn.setIcon(get_safe_icon("lock.png"))
        encrypt_btn.setMinimumHeight(44)
        encrypt_btn.clicked.connect(self.encrypt_file)
        buttons_layout.addWidget(encrypt_btn)

        decrypt_btn = QPushButton('Çöz')
        decrypt_btn.setIcon(get_safe_icon("unlock.png"))
        decrypt_btn.setMinimumHeight(44)
        decrypt_btn.clicked.connect(self.decrypt_file)
        buttons_layout.addWidget(decrypt_btn)

        card_layout.addLayout(buttons_layout)
        card.setLayout(card_layout)
        outer_layout.addWidget(card)

        # Pencere büyütüldüğünde fazla dikey alan burada, kart ile alt
        # bölüm (durum/ilerleme/imza) arasında mantıklı biçimde toplanır.
        outer_layout.addStretch(1)

        # --- Durum ve İlerleme ---
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #E4EBF3; font-size: 13px; background: transparent;")
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setVisible(False)
        outer_layout.addWidget(self.status_label)

        progress_layout = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(22)
        self.progress_bar.setVisible(False)

        self.cancel_process_btn = QPushButton("İptal Et")
        self.cancel_process_btn.setObjectName("btn_cancel")
        self.cancel_process_btn.setIcon(get_safe_icon("cancel.png"))
        self.cancel_process_btn.setMinimumHeight(30)
        self.cancel_process_btn.setVisible(False)
        self.cancel_process_btn.clicked.connect(self.cancel_process)

        progress_layout.addWidget(self.progress_bar)
        progress_layout.addWidget(self.cancel_process_btn)
        outer_layout.addLayout(progress_layout)

        # --- Geliştirici imzası (tek yerde, net okunur) ---
        bottom_divider = QFrame()
        bottom_divider.setObjectName("divider")
        outer_layout.addWidget(bottom_divider)

        credit_label = QLabel(DEVELOPER_CREDIT)
        credit_label.setAlignment(Qt.AlignCenter)
        credit_label.setStyleSheet(
            "font-size: 13px; font-weight: 600; color: #8FB3D9; letter-spacing: 1px; "
            "margin-top: 2px; background: transparent;"
        )
        outer_layout.addWidget(credit_label)

        self.setLayout(outer_layout)
        self.setMinimumSize(540, 620)
        self.resize(560, 650)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.accept()
        else:
            event.ignore()

    def dropEvent(self, event):
        files = [u.toLocalFile() for u in event.mimeData().urls()]
        if files:
            self.selected_file = files[0]
            self.file_label.setText(f'Seçilen Dosya: {os.path.basename(self.selected_file)}')

    def select_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, 'Dosya Seç', '', 'Tüm Dosyalar (*)')
        if file_path:
            self.selected_file = file_path
            self.file_label.setText(f'Seçilen Dosya: {os.path.basename(file_path)}')

    def show_processing(self):
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.status_label.setText("İşlem başlatılıyor...")
        self.status_label.setVisible(True)
        self.cancel_process_btn.setEnabled(True)
        self.cancel_process_btn.setVisible(True)

    def update_progress(self, value):
        self.progress_bar.setValue(value)

    def update_status(self, text):
        self.status_label.setText(text)

    def cancel_process(self):
        if self.worker and self.worker.isRunning():
            self.cancel_process_btn.setEnabled(False)
            self.update_status("İptal ediliyor, lütfen bekleyin...")
            self.worker.requestInterruption()

    def show_message(self, title, message, icon_type):
        msg = QMessageBox(self)
        msg.setWindowTitle(title)
        msg.setText(message)

        if icon_type == "success":
            msg.setIcon(QMessageBox.Information)
        elif icon_type == "error":
            msg.setIcon(QMessageBox.Critical)
        elif icon_type == "warning":
            msg.setIcon(QMessageBox.Warning)

        msg.exec_()

    def _confirm_delete_original(self):
        if self.delete_checkbox.isChecked():
            reply = QMessageBox.question(
                self, 'Kalıcı Silme Onayı',
                f"Orijinal dosya ({os.path.basename(self.selected_file)}) işlem bittikten sonra KALICI OLARAK silinecek.\nEmin misiniz?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No
            )
            return reply == QMessageBox.Yes
        return True  # Silme seçili değilse direkt devam et

    def encrypt_file(self):
        if not self.selected_file:
            self.show_message('Uyarı', 'Lütfen bir dosya seçin!', "warning")
            return

        dialog = PasswordDialog('Şifre Belirle', 'Güvenli Şifreleme Anahtarı Yaratın:', mode='encrypt', parent=self)
        if dialog.exec_():
            key_text = dialog.get_password()
            if not key_text:
                return

            default_save = self.selected_file + ".enc"
            save_path, _ = QFileDialog.getSaveFileName(self, 'Şifrelenmiş Dosyayı Kaydet', default_save, 'Encrypted Files (*.enc);;All Files (*)')
            if not save_path:
                return

            if os.path.abspath(save_path) == os.path.abspath(self.selected_file):
                self.show_message('Hata', 'Hedef dosya ile kaynak dosya aynı olamaz! Lütfen farklı bir isim girin.', "error")
                return

            if not self._confirm_delete_original():
                return

            self.show_processing()
            del_orig = self.delete_checkbox.isChecked()

            self.worker = CryptoWorker('encrypt', self.selected_file, save_path, key_text, del_orig)
            self.worker.progress.connect(self.update_progress)
            self.worker.status.connect(self.update_status)
            self.worker.finished.connect(self.on_process_finished)
            self.worker.start()

    def _get_original_extension_from_header(self, filepath):
        header = read_gokt_header(filepath)
        if header:
            return header[2]  # ext_str index 2'de
        return ""

    def decrypt_file(self):
        if not self.selected_file:
            self.show_message('Uyarı', 'Lütfen bir dosya seçin!', "warning")
            return

        dialog = PasswordDialog('Şifre Gir', 'Çözme Anahtarı Girin:', mode='decrypt', parent=self)
        if dialog.exec_():
            key_text = dialog.get_password()
            if not key_text:
                return

            orig_ext = self._get_original_extension_from_header(self.selected_file)
            base_name = os.path.splitext(self.selected_file)[0]
            if base_name.endswith('.enc'):
                base_name = base_name[:-4]
            default_save = f"{base_name}_decrypted{orig_ext}"

            save_path, _ = QFileDialog.getSaveFileName(self, 'Çözülmüş Dosyayı Kaydet', default_save, 'All Files (*)')
            if not save_path:
                return

            if os.path.abspath(save_path) == os.path.abspath(self.selected_file):
                self.show_message('Hata', 'Hedef dosya ile kaynak dosya aynı olamaz! Lütfen farklı bir isim girin.', "error")
                return

            if not self._confirm_delete_original():
                return

            self.show_processing()
            del_orig = self.delete_checkbox.isChecked()

            self.worker = CryptoWorker('decrypt', self.selected_file, save_path, key_text, del_orig)
            self.worker.progress.connect(self.update_progress)
            self.worker.status.connect(self.update_status)
            self.worker.finished.connect(self.on_process_finished)
            self.worker.start()

    def on_process_finished(self, success, message):
        self.progress_bar.setVisible(False)
        self.status_label.setVisible(False)
        self.cancel_process_btn.setVisible(False)

        if success:
            self.show_message('Başarılı', message, "success")
        else:
            self.show_message('Hata', message, "error")


if __name__ == '__main__':
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(GLOBAL_STYLES)

    ex = EncryptDecryptApp()
    ex.show()
    sys.exit(app.exec_())