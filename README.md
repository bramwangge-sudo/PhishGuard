# PhishGuard

Aplikasi deteksi URL phishing berbasis 42 fitur leksikal dan algoritma Random Forest.
Antarmuka dibuat dengan Flutter, backend dengan FastAPI. Prediksi hanya memakai
string URL, tanpa membuka halaman target.

## Struktur

- `phishguard_app/` : aplikasi Flutter (antarmuka)
- `phishguard_backend/` : layanan FastAPI dan model `model_urlphish_rf7.pkl` (Git LFS)

## Cara menjalankan

Prasyarat: Python 3.12, Flutter, dan Git LFS.

```bash
git clone https://github.com/bramwangge-sudo/PhishGuard.git
cd PhishGuard
git lfs pull
```

Backend:

```bash
cd phishguard_backend
pip install fastapi uvicorn scikit-learn==1.6.1 joblib pandas numpy tldextract
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```

Versi scikit-learn harus 1.6.1 agar berkas model dapat dimuat.
Dokumentasi API otomatis tersedia di `http://127.0.0.1:8000/docs`.

Aplikasi Flutter (di terminal lain):

```bash
cd phishguard_app
flutter pub get
flutter run -d chrome
```

Alamat backend dapat diubah dengan `--dart-define=API_BASE=http://alamat:8000`.

## API

- `POST /predict` dengan isi `{"url": "https://contoh.com"}`
- `GET /` untuk memeriksa backend berjalan

URL wajib diawali `http://`, `https://`, atau `www.`; input lain ditolak (422).

## Catatan

Model dilatih pada 22.889 URL (10.899 legitimate dan 11.990 phishing). Dengan
5-fold cross-validation berbasis hostname, accuracy rata-rata 84,43%, F1-score
85,17%, dan ROC-AUC 0,919. Hasil aplikasi ini hanya alat bantu pemeriksaan awal,
bukan jaminan keamanan sebuah URL. Dataset tidak disertakan di repository ini.
