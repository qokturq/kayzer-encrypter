import sys
import ctypes  # Windows başlık çubuğu rengi için
from pathlib import Path
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QPushButton, QLabel,
                             QFileDialog, QMessageBox, QDialog, QLineEdit, QProgressBar,
                             QCheckBox, QHBoxLayout, QFrame, QGraphicsDropShadowEffect)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QByteArray
from PyQt5.QtGui import QColor
from PyQt5.QtSvg import QSvgWidget

from . import APP_NAME, DEVELOPER_CREDIT, __version__
from .crypto import (DEFAULT_KDF, KayzerError, _os_reason, OperationCancelled, decrypt_file, encrypt_file,
                     read_header, suggest_decrypted_name)
from .icons import get_icon, app_icon
from .paths import resource_path
from .password import check_password_strength, password_score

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
        background-color: #132234;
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


def apply_dark_titlebar(widget):
    """Windows 10/11'de başlık çubuğunu koyu yapar; diğer platformlarda hiçbir şey yapmaz."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(widget.winId())
        caption_color = ctypes.c_int(0x00333333)  # 0x00bbggrr formatında koyu gri
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
        dark_mode = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_mode), ctypes.sizeof(dark_mode))
    except Exception:
        pass  # Eski Windows sürümleri bu özniteliği desteklemez; kozmetik, yok sayılır


def show_box(parent, title, text, kind="info"):
    """Düğmesi Türkçe ("Tamam") olan bilgi/uyarı/hata penceresi."""
    icons = {"info": QMessageBox.Information, "warning": QMessageBox.Warning, "error": QMessageBox.Critical}
    box = QMessageBox(icons.get(kind, QMessageBox.Information), title, text, QMessageBox.NoButton, parent)
    box.addButton("Tamam", QMessageBox.AcceptRole)
    box.exec_()


def ask_yes_no(parent, title, text):
    """Evet/Hayır sorusu; varsayılan seçim "Hayır"dır."""
    box = QMessageBox(QMessageBox.Question, title, text, QMessageBox.NoButton, parent)
    yes = box.addButton("Evet", QMessageBox.YesRole)
    no = box.addButton("Hayır", QMessageBox.NoRole)
    box.setDefaultButton(no)
    box.exec_()
    return box.clickedButton() is yes


def install_turkish_qt_strings(app):
    """Qt'nin kendi iletişim kutusu metinlerini (ör. ortak diyaloglar) Türkçeleştirir."""
    from PyQt5.QtCore import QLibraryInfo, QLocale, QTranslator
    translator = QTranslator(app)
    folders = [QLibraryInfo.location(QLibraryInfo.TranslationsPath),
               str(resource_path("PyQt5", "Qt5", "translations"))]
    for folder in folders:
        if translator.load(QLocale("tr_TR"), "qtbase", "_", folder):
            app.installTranslator(translator)
            app._tr_translator = translator  # silinmesin
            return True
    return False


class CryptoWorker(QThread):
    """Şifreleme/çözme işini arka planda çalıştırır; asıl mantık kayzer.crypto'dadır."""
    progress = pyqtSignal(int)
    status = pyqtSignal(str)
    done = pyqtSignal(bool, str)  # QThread.finished ile karışmaması için "done"

    def __init__(self, action, file_path, save_path, password, delete_original, kdf=DEFAULT_KDF):
        super().__init__()
        self.kdf = kdf
        self.action = action
        self.file_path = Path(file_path)
        self.save_path = Path(save_path)
        self.password = password
        self.delete_original = delete_original
        self._last_percent = -1

    def _on_progress(self, processed, total):
        percent = 100 if total <= 0 else min(100, int(processed * 100 / total))
        if percent != self._last_percent:  # sinyal sayısını sınırla
            self._last_percent = percent
            self.progress.emit(percent)

    def run(self):
        extra = {'kdf': self.kdf} if self.action == 'encrypt' else {}
        func = encrypt_file if self.action == 'encrypt' else decrypt_file
        try:
            result = func(
                self.file_path, self.save_path, self.password,
                delete_original=self.delete_original, **extra,
                progress=self._on_progress,
                status=self.status.emit,
                should_cancel=self.isInterruptionRequested,
            )
            verb = 'Şifreleme' if self.action == 'encrypt' else 'Çözme'
            message = f'{verb} tamamlandı!\nKaydedildi: {result.output.name}'
            if result.warning:
                message += f'\n\nUyarı: {result.warning}'
            self.done.emit(True, message)
        except OperationCancelled as e:
            self.done.emit(False, str(e))
        except KayzerError as e:
            self.done.emit(False, str(e))
        except PermissionError:
            self.done.emit(False, "Erişim reddedildi! Dosya başka bir programda açık olabilir veya okuma/yazma izniniz yok.")
        except MemoryError:
            self.done.emit(False, "Yeterli bellek yok. Diğer programları kapatıp yeniden deneyin.")
        except OSError as e:
            self.done.emit(False, f"Disk veya dosya sistemi hatası: {_os_reason(e)}")
        except Exception as e:  # son çare: arayüz donmasın
            self.done.emit(False, f'Beklenmeyen bir hata oluştu: {e}')


class PasswordDialog(QDialog):
    def __init__(self, title, prompt, mode='decrypt', parent=None):
        super().__init__(parent)
        self.mode = mode
        self.setWindowTitle(title)
        self.setFixedSize(380, 300 if mode == 'encrypt' else 210)

        apply_dark_titlebar(self)

        layout = QVBoxLayout()
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        self.label = QLabel(prompt)
        layout.addWidget(self.label)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Parola")
        self.password_input.textChanged.connect(self.update_password_strength)
        layout.addWidget(self.password_input)

        if self.mode == 'encrypt':
            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.Password)
            self.confirm_input.setPlaceholderText("Parolayı tekrar girin")
            layout.addWidget(self.confirm_input)

            self.info_label = QLabel("Kurallar: en az 12 karakter; büyük harf, küçük harf, rakam ve sembol")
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
        self.cancel_btn.setIcon(get_icon("cancel", "#C3D2E3"))
        self.cancel_btn.clicked.connect(self.reject)
        button_layout.addWidget(self.cancel_btn)

        self.ok_btn = QPushButton("Onayla")
        self.ok_btn.setObjectName("btn_accent")
        self.ok_btn.setIcon(get_icon("lock" if mode == 'encrypt' else "unlock", "#06121F"))
        self.ok_btn.clicked.connect(self.accept)
        button_layout.addWidget(self.ok_btn)

        layout.addLayout(button_layout)
        self.setLayout(layout)

    def update_password_strength(self):
        if self.mode != 'encrypt':
            return

        password = self.password_input.text()
        score = password_score(password)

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
                show_box(self, "Hata", "Lütfen parolayı girin!", "warning")
                return

        if self.mode == 'encrypt':
            if self.password_input.text() != self.confirm_input.text():
                show_box(self, "Hata", "Parolalar eşleşmiyor!", "warning")
                return

            is_strong, msg = check_password_strength(self.password_input.text())
            if not is_strong:
                show_box(self, "Zayıf Parola", f"Parola kuralları karşılanmıyor:\n- {msg}", "warning")
                return

        super().accept()


class EncryptDecryptApp(QWidget):
    def __init__(self):
        super().__init__()
        self.selected_file = None
        self.worker = None
        self.initUI()

    def initUI(self):
        self.setWindowTitle(f'{APP_NAME} v{__version__}')
        self.setAcceptDrops(True)

        apply_dark_titlebar(self)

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
        select_file_btn.setIcon(get_icon("folder", "#C3D2E3"))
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
        encrypt_btn.setIcon(get_icon("lock", "#06121F"))
        encrypt_btn.setMinimumHeight(44)
        encrypt_btn.clicked.connect(self.encrypt_file)
        buttons_layout.addWidget(encrypt_btn)

        decrypt_btn = QPushButton('Çöz')
        decrypt_btn.setIcon(get_icon("unlock", "#FFFFFF"))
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
        self.cancel_process_btn.setIcon(get_icon("cancel", "#C3D2E3"))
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
            candidate = Path(files[0])
            if candidate.is_file():
                self.selected_file = candidate
                self.file_label.setText(f'Seçilen Dosya: {candidate.name}')

    def select_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, 'Dosya Seç', '', 'Tüm Dosyalar (*)')
        if file_path:
            self.selected_file = Path(file_path)
            self.file_label.setText(f'Seçilen Dosya: {self.selected_file.name}')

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
        kind = {"success": "info", "error": "error", "warning": "warning"}.get(icon_type, "info")
        show_box(self, title, message, kind)

    def _confirm_delete_original(self):
        if self.delete_checkbox.isChecked():
            return ask_yes_no(
                self, 'Kalıcı Silme Onayı',
                f"Orijinal dosya ({self.selected_file.name}) işlem bittikten sonra KALICI OLARAK silinecek.\nEmin misiniz?")
        return True  # Silme seçili değilse direkt devam et

    def _busy(self):
        return self.worker is not None and self.worker.isRunning()

    def closeEvent(self, event):
        if self._busy():
            if not ask_yes_no(self, 'İşlem Sürüyor',
                              'Bir işlem devam ediyor. İptal edip kapatmak istiyor musunuz?'):
                event.ignore()
                return
            self.worker.requestInterruption()
            self.worker.wait(15000)  # geçici dosya temizliği tamamlansın
        event.accept()

    def encrypt_file(self):
        if self._busy():
            return
        if not self.selected_file:
            self.show_message('Uyarı', 'Lütfen bir dosya seçin!', "warning")
            return

        dialog = PasswordDialog('Parola Belirle', 'Güçlü bir parola belirleyin:', mode='encrypt', parent=self)
        if dialog.exec_():
            key_text = dialog.get_password()
            if not key_text:
                return

            default_save = str(self.selected_file) + ".enc"
            save_path, _ = QFileDialog.getSaveFileName(self, 'Şifrelenmiş Dosyayı Kaydet', default_save, 'Şifreli Dosyalar (*.enc);;Tüm Dosyalar (*)')
            if not save_path:
                return

            if Path(save_path).resolve() == self.selected_file.resolve():
                self.show_message('Hata', 'Kayıt dosyası kaynak dosyayla aynı olamaz! Lütfen farklı bir ad girin.', "error")
                return

            if not self._confirm_delete_original():
                return

            self.show_processing()
            del_orig = self.delete_checkbox.isChecked()

            self.worker = CryptoWorker('encrypt', self.selected_file, Path(save_path), key_text, del_orig)
            self.worker.progress.connect(self.update_progress)
            self.worker.status.connect(self.update_status)
            self.worker.done.connect(self.on_process_finished)
            self.worker.start()

    def _get_original_extension_from_header(self, filepath):
        try:
            return read_header(filepath).ext
        except (KayzerError, OSError):
            return ""

    def decrypt_file(self):
        if self._busy():
            return
        if not self.selected_file:
            self.show_message('Uyarı', 'Lütfen bir dosya seçin!', "warning")
            return

        try:
            read_header(self.selected_file)
        except KayzerError as e:
            self.show_message('Hata', str(e), "error")
            return
        except OSError as e:
            self.show_message('Hata', f"Dosya okunamadı: {e}", "error")
            return

        dialog = PasswordDialog('Parola Gir', 'Dosyanın parolasını girin:', mode='decrypt', parent=self)
        if dialog.exec_():
            key_text = dialog.get_password()
            if not key_text:
                return

            orig_ext = self._get_original_extension_from_header(self.selected_file)
            default_save = str(self.selected_file.with_name(suggest_decrypted_name(self.selected_file, orig_ext)))

            save_path, _ = QFileDialog.getSaveFileName(self, 'Çözülmüş Dosyayı Kaydet', default_save, 'Tüm Dosyalar (*)')
            if not save_path:
                return

            if Path(save_path).resolve() == self.selected_file.resolve():
                self.show_message('Hata', 'Kayıt dosyası kaynak dosyayla aynı olamaz! Lütfen farklı bir ad girin.', "error")
                return

            if not self._confirm_delete_original():
                return

            self.show_processing()
            del_orig = self.delete_checkbox.isChecked()

            self.worker = CryptoWorker('decrypt', self.selected_file, Path(save_path), key_text, del_orig)
            self.worker.progress.connect(self.update_progress)
            self.worker.status.connect(self.update_status)
            self.worker.done.connect(self.on_process_finished)
            self.worker.start()

    def on_process_finished(self, success, message):
        self.progress_bar.setVisible(False)
        self.status_label.setVisible(False)
        self.cancel_process_btn.setVisible(False)

        if success:
            self.show_message('Başarılı', message, "success")
        else:
            self.show_message('Hata', message, "error")


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(GLOBAL_STYLES)
    app.setWindowIcon(app_icon())
    install_turkish_qt_strings(app)

    ex = EncryptDecryptApp()
    ex.show()
    return app.exec_()